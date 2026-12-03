// Compendium Note · staging probe helpers (cn/step0). No secrets are printed or persisted.
import { createHash, randomBytes } from 'node:crypto';

export const md5 = (s) => createHash('md5').update(s).digest('hex');
/** Turnstile test sitekey 1x00000000000000000000AA yields this dummy token; test secret accepts it. */
export const TURNSTILE_DUMMY = 'XXXX.DUMMY.TOKEN.XXXX';
/** Random password that only lives in this process' memory. */
export const ephemeralPassword = () => randomBytes(32).toString('base64url');

export class Client {
  constructor(base) { this.base = base.replace(/\/$/, ''); this.jar = new Map(); }
  cookieHeader() { return [...this.jar].map(([k, v]) => `${k}=${v}`).join('; '); }
  absorb(res) {
    for (const sc of res.headers.getSetCookie?.() ?? []) {
      const [kv] = sc.split(';'); const i = kv.indexOf('=');
      const k = kv.slice(0, i).trim(); const v = kv.slice(i + 1).trim();
      if (/max-age=0/i.test(sc) || v === '') this.jar.delete(k); else this.jar.set(k, v);
    }
  }
  async req(method, path, body, extraHeaders = {}) {
    const headers = { accept: 'application/json', ...extraHeaders };
    if (this.jar.size) headers.cookie = this.cookieHeader();
    if (method !== 'GET' && this.jar.get('csrf')) headers['x-csrf-token'] = this.jar.get('csrf');
    let payload = body;
    if (body !== undefined && !(body instanceof FormData) && typeof body !== 'string') {
      headers['content-type'] = 'application/json'; payload = JSON.stringify(body);
    }
    const t0 = performance.now();
    const res = await fetch(this.base + path, { method, headers, body: payload, redirect: 'manual' });
    const ms = Math.round(performance.now() - t0);
    this.absorb(res);
    const text = await res.text();
    let json; try { json = JSON.parse(text); } catch { json = undefined; }
    return { status: res.status, ms, json, text, headers: res.headers };
  }
  async primeCsrf() { return this.req('GET', '/api/health'); }
}
