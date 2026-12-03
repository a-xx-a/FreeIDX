// XSS harness (cn/step0): runs the real write-path pipeline (postMessageFmt -> xnHtmlSafe -> decorateImages)
// for a normal user (gid=101), then renders every output in Chromium the way the SPA does
// (innerHTML of message_fmt) and records (a) actual script execution, (b) dangerous residue in the DOM.
// Usage: node scripts/cn/xss-harness.mjs <fmt.bundle.mjs> <out.json>
//   bundle: esbuild apps/api/src/core/fmt.ts --bundle --format=esm --platform=neutral --outfile=<bundle>
import { pathToFileURL } from 'node:url';
import { writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { hand, generated } from './xss-corpus.mjs';

const require = createRequire(import.meta.url);
let chromium;
try { ({ chromium } = require('playwright')); } catch { ({ chromium } = require(require('node:child_process').execSync('npm root -g').toString().trim() + '/playwright')); }

const [bundle, outFile] = process.argv.slice(2);
const { postMessageFmt } = await import(pathToFileURL(bundle).href);
const corpus = [...hand.map((p) => ({ src: 'hand', p })), ...generated().map((p) => ({ src: 'gen', p }))];
const rows = corpus.map(({ src, p }, i) => ({ i, src, input: p, output: postMessageFmt({ message: p, doctype: 0, quotepid: 0 }, 101).message_fmt }));

const browser = await chromium.launch();
const page = await browser.newPage();
await page.setContent('<!doctype html><html><head><meta charset="utf-8"></head><body><div id="root"></div></body></html>');
await page.evaluate(() => { window.__hits = []; window.X = (n) => window.__hits.push(n); });
page.on('dialog', (d) => d.dismiss());

const BATCH = 200;
const findings = [];
for (let b = 0; b < rows.length; b += BATCH) {
  const chunk = rows.slice(b, b + BATCH);
  const res = await page.evaluate((chunk) => {
    // native refs: payloads may clobber document.* via <img name=...> (that is one of the findings)
    const mk = Document.prototype.createElement.bind(document);
    const root = window.__root ?? (window.__root = Document.prototype.getElementById.call(document, 'root'));
    root.textContent = '';
    const EMBED = [/^https?:\/\/player\.youku\.com\/embed\//i, /^https?:\/\/(www\.)?youtube(-nocookie)?\.com\/embed\//i, /^https?:\/\/player\.bilibili\.com\/player\.html\?/i, /^https?:\/\/player\.vimeo\.com\/video\//i];
    const out = [];
    for (const r of chunk) {
      const box = mk('div');
      box.dataset.i = String(r.i);
      box.innerHTML = r.output; // what React's dangerouslySetInnerHTML does
      root.appendChild(box);
      const issues = [];
      for (const el of box.querySelectorAll('*')) {
        const tag = el.tagName.toLowerCase();
        if (['script', 'style', 'object', 'form', 'base', 'meta', 'link', 'svg', 'math', 'input', 'video', 'audio', 'details', 'template', 'textarea', 'button', 'frame', 'frameset'].includes(tag)) issues.push(`tag:${tag}`);
        for (const a of el.attributes) {
          const n = a.name.toLowerCase();
          if (n.startsWith('on')) issues.push(`handler:${n}`);
          if (['srcdoc', 'formaction', 'action', 'xlink:href', 'background', 'dynsrc', 'lowsrc', 'data', 'poster'].includes(n)) issues.push(`attr:${n}`);
          if (['href', 'src'].includes(n)) {
            const v = (tag === 'a' || tag === 'area') ? el.href : (el.src ?? a.value);
            if (/^\s*(javascript|vbscript|data:text|data:image\/svg)/i.test(v)) issues.push(`url:${n}=${v.slice(0, 40)}`);
          }
          if (n === 'name') issues.push(`clobber:name=${a.value}`);
          if (n === 'class') issues.push(`class=${a.value.slice(0, 40)}`);
        }
        if (tag === 'iframe' || tag === 'embed') {
          const s = el.getAttribute('src') ?? '';
          if (s && !EMBED.some((re) => re.test(s))) issues.push(`frame-src:${s.slice(0, 50)}`);
        }
        const st = el.getAttribute('style') ?? '';
        if (/url\(|expression|behavior|javascript/i.test(st)) issues.push(`style:${st.slice(0, 60)}`);
        // fire the usual interaction events at every element (inline handlers would run)
        for (const ev of ['mouseover', 'pointerenter', 'focus', 'click', 'animationstart', 'toggle', 'error', 'load']) {
          try { el.dispatchEvent(new Event(ev)); } catch {}
        }
      }
      out.push({ i: r.i, issues });
    }
    return out;
  }, chunk);
  await page.waitForTimeout(400); // let onerror/onload of real resources fire
  for (const r of res) if (r.issues.length) findings.push(r);
}
const hits = await page.evaluate(() => window.__hits);
// DOM clobbering probe: render each name-payload alone and check the document API that the SPA relies on
const clobber = [];
for (const r of rows.filter((x) => /name=/.test(x.output))) {
  const p2 = await browser.newPage();
  await p2.setContent(`<!doctype html><body><div>${r.output}</div></body>`);
  clobber.push({ i: r.i, output: r.output, check: await p2.evaluate(() => Object.fromEntries(['cookie', 'getElementById', 'createElement', 'querySelector'].map((k) => { try { return [k, Object.prototype.toString.call(document[k])]; } catch (e) { return [k, 'native(' + e.name + ')']; } }))) });
  await p2.close();
}
await browser.close();

const byIssue = {};
for (const f of findings) for (const s of f.issues) { const k = s.split(/[:=]/)[0]; byIssue[k] = (byIssue[k] ?? 0) + 1; }
const summary = { payloads: rows.length, hand: hand.length, generated: rows.length - hand.length, executed: [...new Set(hits)].length, executedIds: [...new Set(hits)], payloadsWithResidue: findings.length, byIssue };
writeFileSync(outFile, JSON.stringify({ summary, findings: findings.map((f) => ({ ...f, input: rows[f.i].input, output: rows[f.i].output })), clobber, executedRows: [...new Set(hits)].map((n) => rows.find((r) => r.input.includes(`X(${n})`))) }, null, 1));
console.log(JSON.stringify(summary, null, 1));
