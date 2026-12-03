# FORUM 00 · A FreeIDX próbája és átvilágítása (0. lépés)

> Ág: `cn/step0` · Upstream-alap: `FreeIDX/FreeIDX@f5274fd` (a fork `main`-je ezzel azonos) · Dátum: 2026-12-03
> Staging: <https://forum-staging.ph1st.workers.dev> (csak workers.dev, route/domain/DNS nincs)

## 0. Összesítő: a 8 feladat

| # | Feladat | Bizonyíték | Állapot |
|---|---|---|---|
| 1 | Kiindulás: commit, csomagkezelő, tesztek, `pnpm audit`, kódsor | §1; `pnpm -r test`: 52 fájl / **690 teszt zöld**; audit: 32 lelet (3 krit., 10 magas), mind fejlesztői eszközben, kivéve Hono és React Router | ✅ |
| 2 | Staging `forum-staging-*` erőforrásokkal, Turnstile teszt-kulcsokkal, mérés | §2; `scripts/cn/staging-probe.mjs`, `docs/cn/staging-probe-result.json` | ✅ |
| 3 | Biztonsági átvilágítás (fő rész) | §3: **2 élőben bizonyított súlyos hiba** (kreditnyomtatás, admin-mentéses tárolt XSS), DOM-clobbering-DoS, adathalász-átfedés, sütik, CSP hiánya; XSS-korpusz: 8 272 payload, 0 végrehajtás | ✅ |
| 4 | Karcsúsítás modulonként | §4 | ✅ |
| 5 | A belépés cseréje (terv) | §5 | ✅ |
| 6 | Elhelyezés: `/forum*` vagy aldomain | §6: **`forum.compendiumnote.com`** az ajánlás | ✅ |
| 7 | Méretezés: D1 10 GB-os plafon | §7 | ✅ |
| 8 | Becslés + GO / NO-GO | §8: **feltételes GO**, kb. 9–13 CC-kör | ✅ |

### TL;DR
1. **A FreeIDX szakmailag erős alap.** A HTML-szűrő a 8 272 XSS-mintából egyet sem engedett lefutni. A tesztkészlet sűrű (690 teszt), a kód kommentjei sok támadási felületet már elemeznek.
2. **Van viszont két súlyos hiba, mindkettő élőben bizonyítva.**
   - (a) Egy fizetős melléklettel bárki **korlátlan kreditet nyomtathat** magának, és a fizetős fájlt a második próbálkozásra ingyen viszi el.
   - (b) Ha egy admin az admin-felületen **egyszerűen újramenti** egy támadó témáját, a támadó eredeti, szűretlen HTML-je **tárolt XSS-ként** élesedik.
3. **Védelmi mélység: hiányos.** Nincs CSP és nincs más biztonsági fejléc. A `sid`/`at` süti `Secure` nélkül megy ki. Az admin minden sima belépéskor automatikusan admin-tokent kap. A `name` és `class` attribútum DOM-clobberinghez és adathalász-átfedéshez nyit utat.
4. **Javaslat: feltételes GO.** Előbb a javítások és a karcsúsítás jönnek, utána a közös Compendium-fiókra cserélt belépés, `forum.compendiumnote.com` aldomainen, saját CSP-vel. Menedzselt Discourse akkor jobb, ha nincs tartós fejlesztői kapacitás a fork karbantartására (§8).

---

## 1. Kiindulás

| Tétel | Érték |
|---|---|
| Upstream commit | `f5274fde5b4f3e6343630c702bf7672f2115d413` (fork `main` = upstream `main`) |
| Csomagkezelő | `pnpm@11.9.0` (corepack), Turborepo 2.11.7, Node 22 |
| Tesztek | `pnpm -r test` → **52 tesztfájl, 690 teszt, mind zöld** (vitest 3) |
| `pnpm audit` | 32 lelet: 3 kritikus, 10 magas, 17 közepes, 2 alacsony |

**Az audit értelmezése.** A futásidőben is releváns tételek:
- **`hono` 4.13.13** (<4.13.16). Az érintett helperek (`mount`, `validator('form')`, `csrf()`, `css`) **nincsenek használatban**. A RegExpRouter-advisory (GHSA-h7mg-cq63-vhpq: wildcard middleware kimaradhat) viszont potenciálisan érinti az `app.use('/api/admin/*', adminGuard())` mintát. A stagingon próbált admin-végpont nem-adminnak `403`-at adott, de **a frissítés kötelező és triviális**.
- **`react-router` 7.18.4** (<7.18.5). DoS és turbo-stream prototype pollution; frissítendő.

A többi tétel (`tinypool`/`vitest`, `cross-spawn`/`eslint`, `undici`/`ws`/`sharp` a `wrangler` alatt, `vite`) fejlesztői, CI- vagy deploy-eszköz. Ezeket a Workerbe csomagolt kód nem tartalmazza.

**Kódsor** (fizikai sorok, a modul-táblákban nem üres, nem komment sorok):

| Terület | Sor |
|---|---|
| `apps/api/src` (backend) | 28 413 |
| — `core/*` | ~6 600 (ebből `sanitize.ts` 429, `auth/` 279, `points.ts` 529, `order.ts` 483, `payment/` 444) |
| — `modules/*` | ~11 000 (admin 3 717, thread 1 235, attach 908, write 810, my 625, credits 532, auth 509, seo 519) |
| — `extensions/*` | ~7 500 (light 2 192, mcp 1 918, seo 690, related 466, paypal 396, geo 325, stripe 302, legacy 295, checkin 267, toc 241, ads 208, card 199) |
| `apps/api/test` | 10 414 |
| `apps/web/src` (React) | 29 037 (admin 11 754, themes 7 246, components 4 508) |
| `packages/shared/src` | 18 929 (nagyrészt i18n-szótár, 10 nyelv) |
| `apps/api/migrations` | 822 (34 migráció) |

---

## 2. Staging és mérés

**Erőforrások** (mind saját, `forum-staging-` előtaggal):

| Típus | Név | Megjegyzés |
|---|---|---|
| Worker | `forum-staging` | <https://forum-staging.ph1st.workers.dev>; `workers_dev = true`, `preview_urls = false`, route nincs |
| D1 | `forum-staging-db` | régió: ENAM (élesben `weur` hely-tipp javasolt) |
| KV | `forum-staging-cache` | |
| R2 | `forum-staging-files` | |

**Konfiguráció.** A `scripts/cn/forum-staging-config.sh` a `wrangler.toml`-ból generálja a git-ignorált `apps/api/wrangler.forum-staging.toml`-t; az erőforrás-azonosítókat név alapján keresi ki.

**Titkok** (csak `wrangler secret put`, stdin-ről, generálva, soha ki nem írva):
- `JWT_SECRET`, `ADMIN_JWT_SECRET`, `SECRETS_MASTER_KEY`;
- `TURNSTILE_SECRET` = a Cloudflare nyilvános teszt-titka (`1x0000000000000000000000000000000AA`);
- a frontend `VITE_TURNSTILE_SITEKEY=1x00000000000000000000AA` értékkel épült.

**Alap-admin.** A seed a README-ben közzétett `admin@admin.com` / `1` fiókot hozza létre (régi md5-hash).
- A HTTP-s forgatás a sandbox proxyja miatt elsőre nem ment.
- Ezért a hash-t közvetlenül a D1-ben cseréltem: PBKDF2 egy véletlen, soha le nem írt jelszóból, `token_version + 1`.
- Ellenőrzés: `pw_prefix = pbkdf2$sha256$`, `token_version = 1`, **0 munkamenet**. A kb. 3 perces ablakban senki nem lépett be.
- **A jelszót senki nem ismeri.** Admint így adunk:
  ```bash
  cd apps/api && npx wrangler d1 execute forum-staging-db --remote -c wrangler.forum-staging.toml --command "UPDATE bbs_user SET gid = 1 WHERE email = 'SAJAT@EMAIL'"
  ```

**Mérés** (a sandbox → workers.dev, egyszeri futás, medián; `docs/cn/staging-probe-result.json`):

| Folyamat | Eredmény | ms |
|---|---|---|
| Regisztráció (e-mail-ellenőrzés kikapcsolva, Turnstile teszt) | ✅ | ~400–900 |
| Belépés | ✅ | **338** (medián, 5×) |
| Új téma | ✅ | **698** (medián, 3×; az első hideg: 1 510) |
| Válasz | ✅ | **800** (medián, 3×) |
| Téma olvasása vendégként | ✅ | 327, majd **52** a 2. olvasáskor (`x-edge-cache: HIT`) |
| Képfeltöltés (R2) + témához csatolás | ✅ | 490 + 947 |
| Moderálás: kiemelés / lezárás / törlés | ✅ | 421 / 300 / 788 |
| Válasz lezárt témába | elutasítva (`code -3`) ✅ | 199 |
| Nem-admin → `/api/admin/threads` | `403` ✅ | 49 |

---

## 3. Biztonsági átvilágítás

Súlyossági skála: **Kritikus** · **Magas** · **Közepes** · **Alacsony** · Info. A „Bizonyíték” oszlop `fájl:sor` hivatkozásokat ad az upstream `f5274fd` állapotára. Az ✅**élő** jelölés azt jelenti, hogy a stagingon reprodukáltam.

### 3.1 A posztok HTML-szűrője (`apps/api/src/core/sanitize.ts`)

**Módszer** (`scripts/cn/xss-corpus.mjs`, `scripts/cn/xss-harness.mjs`; eredmény: `docs/cn/xss-result.json`):
1. A valódi írási útvonalat futtattam normál felhasználóként (gid=101): `postMessageFmt` → `xnHtmlSafe` → `decorateImages`, esbuild-del csomagolva.
2. **161 kézi payload**. Források: az OWASP XSS Filter Evasion mintái, `javascript:` decimális, hex és nullákkal kitömött entitásokkal, `&colon;`, `&Tab;`, `&NewLine;`, SVG/MathML, `style`/`expression`/`behavior`/`url()`, `font`, `ed2k`/`thunder`/`qvod`/`magnet`, komment- és CDATA-parser-eltérések, `\f`/`\0`-trükkök, iframe-whitelist-kijátszás.
3. **8 111 generált mutáció**: tag × eseménykezelő × elválasztó × idézés, illetve URL-attribútum × séma-kódolás, valamint CSS-tulajdonság × séma.
4. Minden kimenetet **valódi Chromiumban** rendereltem úgy, ahogy az SPA (`dangerouslySetInnerHTML`, `ThreadPage.tsx:1066,1616,1645`). A DOM-ot minden eseménytípussal megbökdöstem, és a maradék veszélyes jeleket statikusan is vizsgáltam.

**Eredmény: 8 272 payload, 0 végrehajtás.** A szűrő attól erős, hogy újraszerializál:
- minden attribútumot idézőjelbe tesz és `"`→`&quot;` cserét végez;
- szövegben soha nincs nyers `<`;
- a tag- és attribútumnév szigorú fehérlistán van;
- az URL-eket entitás-dekódolás után ellenőrzi (`sanitize.ts:159-164`, `:406`);
- az iframe/embed `src` csak videós lejátszó lehet (`packages/shared/src/video-embed.ts:10-15`).

| # | Lelet | Súly | Bizonyíték | Javaslat |
|---|---|---|---|---|
| S1 | **Admin-posztok szűrés nélkül**. Az admin-felület szerkesztő ablaka a nyers `message`-et tölti vissza és menti, ezért **egy támadó témájának puszta újramentése** (pl. áthelyezés) szűretlenül élesíti a támadó eredeti HTML-jét. ✅**élő**: tid 6, `onerror` → `document.title = 'CN-STEP0-XSS'` lefutott Chromiumban | **Kritikus** (tárolt XSS mindenkinek, admin-asszisztált) | `core/fmt.ts:155` (`gid === 1 ? message : xnHtmlSafe(message)`); `modules/admin/forums.ts:551` (`GroupId.ADMIN`); `apps/web/src/admin/pages/ThreadAdminPage.tsx:163,170`; a nyers bemenet a `bbs_post.message`-ben marad (`fmt.ts:160`); front-end szerkesztés: `write/routes.ts:180` (szerkesztő gid-je) | Az admin-kivétel megszüntetése: **mindig `xnHtmlSafe`**. A szerkesztés mindig a *szerző* jogán fusson. A `message` oszlopot is szűrve kell tárolni, vagy a szerkesztőbe csak a `message_fmt` töltődjön. |
| S2 | **`name` attribútum → DOM clobbering**. `<img name="createElement">` felülírja a `document.createElement`-et, a React összeomlik, **a téma oldala tartósan a vázképernyőn ragad** (`f.createElement is not a function`). ✅**élő** (tid 7, `docs/cn/img/poc-clobber-dos.png`) | **Magas** (tartós DoS bármely témára vagy válaszra; más gadgetekkel súlyosabb is lehet) | `sanitize.ts:90` (`['name', … P.word]`); a SINGLE/WHITE_TAG listában `img`, `embed`, `iframe`, `a` | `name` törlése a fehérlistáról; ha horgony kell, `id`/`name` helyett `user-content-` előtag. |
| S3 | **`class` → adathalász-átfedés**. A felhasználó az oldal saját Tailwind-osztályait használhatja (`fixed inset-0 z-50 bg-white`), így teljes oldalas „Session expired – kattints” réteget rak egy külső linkkel. ✅**élő** (tid 8, `docs/cn/img/poc-class-overlay.png`) | **Közepes** | `sanitize.ts:72` (`['class', … P.safe]`) | `class` törlése, vagy szigorú engedélylista (pl. csak `language-*` a kódblokkokhoz). |
| S4 | **Külső erőforrás CSS-ből és `img`-ből**: `background-image:url(//…)` és tetszőleges `https://` kép → követőpixel, az olvasók IP-címe kiszivárog | Alacsony | `sanitize.ts:108,110`; `img_url` `:23` | A CSS `url()` tiltása; külső képek proxyzása (a `localizeRemoteImages` már letölti a képeket R2-be: `modules/attach/remote.ts`). |
| S5 | **Régi linktípusok**: `ed2k://`, `thunder://`, `qvod://`, `magnet://` engedélyezett `href` | Alacsony (nem futtat kódot, de idegen protokoll-kezelőt indít) | `sanitize.ts:25,65` | Törlés (§4). |
| S6 | `<a target="_blank">` `rel` nélkül; nincs `rel="nofollow ugc"` | Alacsony (SEO-spam vonzó) | `sanitize.ts:78` | Írásnál `rel="nofollow ugc noopener"` kényszerítése. |
| S7 | Negatív `margin`, `min-height` legfeljebb 80 000px → elrendezés-rombolás | Alacsony | `sanitize.ts:103,129` | Szűkebb tartomány, `margin` csak nem-negatív. |

> Pozitív: a régi parser-trükkök (`<!-->`, `<![CDATA[`, `\f`-szeparátor, `&#0000058`, `&colon;`) mind elhasaltak.
> A `% 256` entitás-dekódolás konzervatív, vagyis inkább elutasít.

### 3.2 Belépés, sütik, CSRF, kizárás, Turnstile

| # | Lelet | Súly | Bizonyíték | Javaslat |
|---|---|---|---|---|
| A1 | **Kliens-oldali md5-előhash**: a 32 hex karakteres md5 maga a jelszó-ekvivalens („pass-the-hash”). A szerver nem tud erősségi szabályt kényszeríteni, csak a 32 hexet ellenőrzi | Közepes | `core/auth/validate.ts:143-148`; `web/src/lib/api.ts` (előhash) | SSO-val megszűnik (§5). Addig is a valódi jelszót kell küldeni TLS-en, és a szerveren szabály. |
| A2 | **PBKDF2 20 000 iteráció** (az OWASP 2023-as ajánlása PBKDF2-SHA256-ra 600 000). A CPU-plafon miatt választották | Közepes | `core/auth/index.ts:11` | SSO-val megszűnik. Ha marad: Workers Paid CPU-kerettel ≥ 300k, vagy migrálás. |
| A3 | **Régi md5-ág**: `md5(md5(pw)+salt)`, és **nincs automatikus átírás**, csak `upgradeNeeded` jelzés. A seed-admin is így indul, nyilvános jelszóval | Közepes (élesben **Magas**, ha a seed-admint nem cserélik) | `core/auth/index.ts:94-96,112-115`; `modules/auth/routes.ts:401-408`; `seed/seed.sql` (s4_admin) | Az ág törlése; seed-admin helyett explicit `UPDATE … gid = 1`. |
| A4 | **A `sid`/`at`/`admin_at` süti `Secure` nélkül megy ki**, ha a `SITE_URL` nincs https-sel kitöltve (alapból üres). ✅**élő**: `sid=…; Max-Age=8640000; Path=/; HttpOnly; SameSite=Lax`, `Secure` nincs. A `csrf` és az admin-guard ugyanakkor a kérés protokolljából dönt, ez inkonzisztens | Közepes | `modules/auth/routes.ts:159,450,581` vs `middleware/csrf.ts:36`, `middleware/admin.ts:22` | Egységesen `isHttpsRequest(c)`, és `__Host-` előtag: `__Host-sid`, `__Host-csrf` (§6). |
| A5 | **Hosszú élettartam**: az `at` JWT és a `sid` 100 napig él; minden süti `Path=/` | Alacsony | `core/auth/jwt.ts:21` | 7–30 nap, csúszó megújítással. |
| A6 | **Admin step-up csak névleges**: gid=1 esetén minden sima belépés automatikusan kiadja az `admin_at`-et (1 óra, csúszó). ✅**élő** (`admin_at cookie issued on plain login: true`) | Közepes | `modules/auth/routes.ts:165-169`; `middleware/admin.ts:41-42` | Az `admin_at` csak `/api/auth/admin-token` (újrahitelesítés) után; SSO-nál `max_age`/`prompt=login`. |
| A7 | **Fiók-felderítés**: a belépés eltérő hibát ad hiányzó e-mailre, hiányzó névre és rossz jelszóra; a regisztráció `emailExists`-t ad | Alacsony | `modules/auth/routes.ts:359` vs `:366`; `:289` | Egységes hiba. A jelszó-visszaállítás már helyesen egységes (`:472-498`). |
| A8 | **Kizárás csak IP × fiók** (5 hiba / 15 perc). Elosztott, sok IP-s próbálkozást nem fog meg | Alacsony–Közepes | `modules/auth/routes.ts:343-349` | Fiókonkénti globális számláló vagy Turnstile kényszerítése a 3. hibától. |
| A9 | **A Turnstile hibánál nyit (fail-open)**: ha a `TURNSTILE_SECRET` hiányzik, **minden ellenőrzés átmegy**. Egy elfelejtett titok csendben kikapcsolja a botvédelmet | Közepes | `core/turnstile.ts:12` | Éles módban fail-closed: indításkor ellenőrizni és riasztani. |
| A10 | **CSRF**: dupla süti, nem munkamenethez kötve; a `/api/auth/*` mentes. A `SameSite=Lax` véd, **de** egy testvér-aldomain a `.compendiumnote.com`-ra be tudna állítani `csrf` sütit (cookie tossing) | Alacsony (aldomain-elhelyezésnél Közepes) | `middleware/csrf.ts:37,41,45` | `__Host-csrf` vagy munkamenethez kötött HMAC-token. |
| A11 | A jelszócserénél nincs hibaszámláló a régi jelszóra | Alacsony | `modules/my/routes.ts` (`changePassword`) | SSO-val megszűnik. |

**Jól megoldott:**
- állandó idejű összehasonlítás (`core/auth/index.ts:49-54`, `csrf.ts`);
- JWT `typ` szerinti szétválasztás a front és az admin között (`jwt.ts:91-93`);
- `token_version`-alapú visszavonás, a kijelentkezés minden munkamenetet töröl (`auth/routes.ts:566-576`);
- a tiltás vizsgálata a munkamenet kiadása **előtt** (`:375-382`);
- ellenőrzőkód CSPRNG-ből, IP- és e-mail-alapú fojtás;
- a jelszó-visszaállítás nem fedi fel a fiókok létezését.

### 3.3 Admin „insert code”, fizetés/kredit/rendelés/PayPal, MCP

| # | Lelet | Súly | Bizonyíték | Javaslat |
|---|---|---|---|---|
| P1 | **Kreditnyomtatás és fizetős melléklet ingyen**. A `chargePoints` a vevő levonását feltételhez köti, a feltöltő jóváírását **nem**. Fedezet nélküli vevőnél a köteg mégis lefut, a feltöltő megkapja az árat, a vevő `insufficient` választ kap. A második kérésnél a jóváírási napló UNIQUE-ütközése `already`-t ad, amit a letöltés **fizetettnek vesz**. Az ár felső korlát nélkül, `allowsell` jog nélkül állítható. ✅**élő**: Bob 0 → **1 000 000** kredit Eve-től (0 kredit); Eve 2. letöltése: `PK paid content` | **Kritikus** (bármely feltöltési joggal bíró user; a kredit átutalható és csoportot léptet) | `core/points.ts:196-216` (feltétel nélküli `creditDeltaStmts`), `:221`, `:225`; `modules/attach/routes.ts:112,126` (ár), `:388-398` | Ha a kredit marad: a jóváírást ugyanahhoz a feltételhez kell kötni (`WHERE changes() > 0`, vagy előbb levonás, aztán ellenőrzött jóváírás); az `already`-t csak a vevő saját naplósora igazolja; árplafon és `allowsell`. **Javaslatunk: a kredit-alrendszer teljes kivágása** (§4). |
| I1 | **Insert code = admin által tárolt, az egész oldalon futó JS**. A kliens a `<script>`-eket újraépíti, hogy lefussanak; nincs CSP; eltávolítás után még 60 mp edge- és 10 perc kliens-cache | Magas (feltört admin = minden látogató) | `extensions/legacy-extensions.ts:211-222`; `modules/plugins/routes.ts:46-56`; `web/src/components/InsertCode.tsx:55,68`; 9 felhasználási hely | **Kivágás.** Ha mégis kell analitika: build-időben, CSP-hash-sel. |
| P2 | Stripe dashboardon indított visszatérítés nem vonja vissza a jogosultságot (`order_no` metadata hiányzik a payment intenten) | Közepes | `extensions/stripe/index.ts:183-193,232-263` | Kivágásnál tárgytalan. |
| P3–P5 | PayPal részleges visszatérítés; hiányzó összeg- vagy pénznem-ellenőrzés; adminból állítható `apiUrl` | Alacsony | `paypal:338-341`; `orchestrator.ts:61`; `paypal:175-185`, `stripe:142-152` | Kivágásnál tárgytalan. |
| P6 | **Rang-végpontok privát fórumok témacímeit szivárogtatják**, publikus edge-cache-sel; a `/api/rank/list` mindenki egyenlegét mutatja | Közepes | `modules/rank/routes.ts:52-74,111,121-133`; `core/cache/edge.ts:237` | Kivágás a kredittel; ha marad: `forumAccessUser` szűrés. |
| M1 | MCP: a limit a HTTP-kérést számolja, nem a tool-hívást (20× batch), és isolate-onként, memóriában él | Közepes | `extensions/mcp/index.ts:294`; `server.ts:253-262`; `auth.ts:198-217` | Kivágás (§4); ha marad: tool-hívásonként, tartós tárban. |
| M2–M6 | MCP: admin bárki nevében tokent adhat; a resource-ok megkerülik a denylistet; az IP-ujjlenyomat sózatlan; a token figyelmen kívül hagyja a `token_version`-t | Alacsony / Info | `admin/mcp.ts:85-89`; `server.ts:172-203`; `auth.ts:109-125,263-266` | Kivágás. |

> Pozitív (fizetés/MCP): szerveroldali árazás és pillanatkép, tulajdonos-ellenőrzés (nincs IDOR), feltételes `UPDATE … WHERE status = ?` állapotgép, idempotens webhook, Stripe HMAC 300 mp-es replay-ablakkal, PayPal hivatalos verify-API, AES-256-GCM titoktár véletlen IV-vel; az MCP-tokenből csak SHA-256 tárolódik, a hatókör a token és az oldal metszete, az írás alapból ki van kapcsolva.
> Gyenge pont: `SECRETS_MASTER_KEY` nélkül a titoktár kulcsa a `JWT_SECRET`-ből származik (`core/crypto.ts:78-87`). **A stagingon külön `SECRETS_MASTER_KEY` van.**

### 3.4 Feltöltések (R2)

| # | Lelet | Súly | Bizonyíték | Javaslat |
|---|---|---|---|---|
| U1 | **A típust csak a kiterjesztés adja**, első bájtokat nem néz (kivétel a WebP-bélyegkép). ✅**élő**: HTML-tartalom `fake.png` néven elfogadva, `image/png`-ként kiszolgálva | Közepes | `modules/attach/core.ts` (`fileExt`/`attachType`/`mimeFor`); `attach/routes.ts:134-140` | Mágikus-bájt ellenőrzés (PNG/JPEG/GIF/WebP), nem egyezésnél `octet-stream` vagy elutasítás. |
| U2 | **Futtatható fájlok engedélyezettek** (`exe`, `bin`, `swf`, `chm`, `torrent`…). ✅**élő**: `x.exe` elfogadva | Közepes (kártevő-terjesztés közösségi fórumon) | `attach/core.ts` (`ATTACH_WHITELIST`) | Szűk lista: képek, `pdf`, `txt`, `zip`. |
| U3 | **Nincs `X-Content-Type-Options: nosniff`** és nincs `Content-Security-Policy: sandbox` a fájlválaszokon. ✅**élő** (preview-fejlécek: `x-content-type-options: null`) | Közepes | `attach/routes.ts:349-355,456-462,483-486` | `nosniff`, valamint `CSP: default-src 'none'; sandbox` minden `/files` és `/api/attachments` válaszra. Ideálisan külön, cookie-mentes fájl-domain. |
| U4 | **SVG**: nincs a listán → `_svg` kiterjesztés, `octet-stream`, „other” típus. ✅**élő** | Info (helyes) | `attach/core.ts` (`storageExt`) | Marad. |
| U5 | **Méret**: 20 MB/fájl, a távoli kép 10 MB (összesen 24 MB, max. 5 kép, 3 átirányítás, mágikus bájt) | Info (helyes) | `attach/core.ts`; `attach/remote.ts:24-32,204` | Marad. Esetleg 10 MB-os korlát. |
| U6 | **Gyorsítótár**: a publikus `max-age=86400` csak akkor jár, ha a vendég is olvashatja és letöltheti, és nem fizetős; egyébként `private, no-store`. A `/files/*` csak `avatar/`, `forum/`, `site/` előtagra él | Info (gondosan megoldott) | `attach/routes.ts:247-262,327,354,470-486` | Marad. |

### 3.5 CSP, biztonsági fejlécek, függőségek

| # | Lelet | Súly | Bizonyíték | Javaslat |
|---|---|---|---|---|
| H1 | **Semmilyen biztonsági fejléc nincs**: CSP, `X-Content-Type-Options`, `frame-ancestors`/`X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, HSTS sincs. ✅**élő** (`/`, `/api/*`, preview) | **Magas** (minden más hibát felerősít: S1, I1, clickjacking) | `apps/web/public/_headers` (csak Cache-Control); a kódban egyik fejléc sincs beállítva | Globális middleware és `_headers`, lásd lent. |
| H2 | **Inline scriptek**: `index.html` (téma-bootstrap) és a szerver által beszúrt `window.__FI_THEME__` | Info (a CSP-hez kell) | `apps/web/index.html:9`; `apps/api/src/index.ts:343` | Nonce vagy hash. |
| H3 | CORS: csak a saját origin és a localhost:5173, `credentials: true` | Info (rendben) | `apps/api/src/index.ts:95-110` | Élesben a localhost törlése. |

**Javasolt CSP** (az insert code és a hirdetések kivágása után):
```
Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-{N}' https://challenges.cloudflare.com;
  frame-src https://challenges.cloudflare.com https://www.youtube-nocookie.com https://player.vimeo.com;
  img-src 'self' data: blob:; media-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self';
  object-src 'none'; base-uri 'none'; form-action 'self' https://compendiumnote.com; frame-ancestors 'none';
  upgrade-insecure-requests
X-Content-Type-Options: nosniff · Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=() · Strict-Transport-Security: max-age=63072000; includeSubDomains
```
Megjegyzések a CSP-hez:
- `img-src` szigorítása (`https:` nélkül) a külső képek R2-re másolásával válik lehetővé, ez S4-et is zárja.
- A `style-src 'unsafe-inline'` a posztok `style` attribútumai miatt kell; jobb a `style-src-attr` szűkítés vagy a `style` attribútum kivágása.

### 3.6 „Vörös csapat”: a három legvalószínűbb támadási út

1. **Regisztráció → kreditnyomtatás → szerepkör-emelés vagy gazdasági visszaélés** (P1).
   - Lépések: két ingyenes fiók; az egyik feltölt egy 10⁹ kredites mellékletet, a másik rákattint. Utána a kredit átutalható (`credits/routes.ts:417-506`), automatikus csoportlépést ad (`points.ts:494-517`), fizetős tartalmat nyit, és a rangsort hamisítja.
   - Költség: 2 perc. Észlelés: nincs riasztás.
   - **Élőben reprodukálva.**
2. **Csali-téma → admin moderál → tárolt XSS mindenkinek** (S1 + H1 + I1).
   - Lépések: a támadó szabálysértő témát nyit, benne rejtett `<img onerror>`. A moderáló admin az admin-panelen áthelyezi vagy átnevezi, a mentés élesíti a nyers HTML-t, és CSP híján a script fut minden olvasónál.
   - Az admin böngészőjében a script olvassa a `csrf` sütit (`httpOnly: false`) és hívja az `/api/admin/*`-ot. Az admin-sütit nem kell ellopni, mert a `SameSite=Lax` az azonos origin miatt nem véd.
   - Innen: insert-code beültetés (I1) = tartós, az egész oldalon futó JS, MCP-token más nevében (M2), felhasználók törlése.
   - **Az első lépés élőben reprodukálva.**
3. **Fiókátvétel**: régi hitelesítő adatok, gyenge botvédelem, nem `Secure` sütik.
   - Lépések: kiszivárgott jelszólistákkal több IP-ről próbálkozik (A8), és ahol a Turnstile-titok hiányzik, ott nincs fék (A9). Az eltérő hibaüzenet elárulja, mely fiók létezik (A7). Az md5-előhash miatt egy kiszivárgott md5 közvetlenül belépés (A1). A `Secure` nélküli `sid`/`at` egy http-re terelt kérésben kiszivárog (A4).
   - SSO-val (§5) **ez az út nagyrészt megszűnik**.

---

## 4. Karcsúsítás (mit vágnánk ki)

| Modul | Backend (sor) | Frontend (sor) | DB | Kockázat | Nehézség | Ajánlás |
|---|---|---|---|---|---|---|
| **Fizetés + VIP + rendelés** (PayPal, Stripe, kártya, orchestrator, `order.ts`) | ~2 480 | ~1 090 (Vip, Order, CardAdmin, VipPlan, OrderAdmin) | `bbs_order`, `bbs_vip_plan`, `bbs_card`, `bbs_user.vip_*` | Alacsony | M | **Vágás**. Csatolási pontok: `index.ts:61-70,230,232,262`; `core/extensions/index.ts:25-27,45-47`; `cron.ts:15-16,303-325`; `csrf.ts` webhook-kivétel |
| **Kredit/pont/rang/fizetős tartalom/automatikus csoportlépés/check-in/V-jelvény** | ~1 890 + V 286 | ~1 160 + V 297 + `MePage` fülek + `[ttPay]` | `bbs_point_log`, `bbs_paylist`, `bbs_user_pay`, `bbs_checkin`, `bbs_v_apply`; kredit-oszlopok | Közepes (minden írási és moderálási útvonal hívja) | L | **Vágás két lépésben**: előbb üres implementáció (no-op), aztán törlés. Itt van P1 és P6 is |
| **Insert code + hirdetések** | ~300 | ~280 | `bbs_ad_slot`, KV | Alacsony | S | **Vágás** (I1; a hirdetések a UI-ban már halottak) |
| **Régi linktípusok** (`ed2k`/`thunder`/`qvod`/`magnet`) | 2 sor + teszt | – | – | Alacsony | S | **Vágás** (`sanitize.ts:25,65`) |
| **`legacy-extensions.ts`** (view-boost, quick-reply, insert-code) | 295 | ~50 | KV | Alacsony | S | **Vágás** (a nézettség-felfújás etikailag is kerülendő) |
| **`.htm` 301 átirányítások** (régi Xiuno URL-ek) | ~50 | – | – | Alacsony | S | **Vágás** (nincs migrálandó régi oldal) |
| **md5-ág + kliens-előhash** | ~40 | ~30 | – | Alacsony | S | **Vágás** az SSO-val |
| **MCP-szerver** | ~2 060 | 178 | `bbs_mcp_token`, `bbs_mcp_audit` | Alacsony | S | **Vágás most**. Később, ha kell, a közös fiók tokenjeivel újra (M1–M6 miatt) |
| **E-mail fiókkészlet** | ~710 | ~320 | – | Alacsony | S | **Vágás** az SSO-val; értesítő e-mailt a közös fiók küldjön |
| `geo.ts` (llms.txt, AI-crawler kapu) | 325 | – | – | Alacsony | S | Megtartható (AI-crawler kontroll hasznos) |
| `light.ts` (az egyetlen téma beállításai) | 2 192 (ebből ~1 230 a 10 nyelv szövege) | – | – | Magas, ha törölnénk | – | **Marad**, a nyelveket szűkíteni |
| `related.ts`, `toc.ts` | 466 + 241 | ~370 | – | – | – | **Marad** (tudásbázishoz hasznos) |
| SEO-prerender, sitemap, JSON-LD | ~1 380 | – | R2 | – | – | **Marad**. Baidu-push és oldal-ellenőrzés vágható |
| Tartalom-nyelvi partíció | ~280 + 30 hivatkozás | – | `thread.lang` | Közepes, ha törölnénk | – | **Marad**, `hu` hozzáadása |
| Plugin-mechanizmus | ~800 | ~720 | KV | Magas, ha törölnénk | L | **Marad, szűkítve** |
| 8 nem használt nyelv (zh/ja/ko/fr/de/es/ru/th) | ~240 i18n-üzenet | i18n JSON (a `shared` 18,9k sorának nagy része) | – | Alacsony | M | **Vágás**, `en-us` + új `hu-hu`. A tartalék nyelv `zh-cn` → `en-us` (`core/i18n/index.ts` ~:466) |

**Összesen** nagyságrendileg **~8–9k backend és ~5k frontend sor** távozik, plusz az i18n-szótárak zöme. Ez a kód kb. egyharmada.

**Magyar nyelv.** Egy `hu-hu` locale kb. 2–4 fejlesztői nap a karcsúsítás után (~250 API-üzenet + ~1,5k UI-szöveg):
- `i18n/locales.ts:22-50`, `bundles.ts`, a `gen/` és `override/` JSON-ok;
- a backend `M()`/`L()` most pontosan 10 pozicionális argumentumot vár; ezt nevesítettre érdemes átírni.

---

## 5. A belépés cseréje (terv)

**Cél:** a FreeIDX saját fiókja helyett a közös **Compendium-fiók** (a piactér Workere, `compendium-marketplace`; OAuth: GitHub, Codeberg, Google, Microsoft, GitLab; e-mail opcionális).

**Folyamat** (`forum.compendiumnote.com` esetén; §6):
1. A fórum gombja `https://compendiumnote.com/auth/authorize?client=forum&state=…&redirect=https://forum.compendiumnote.com/sso/callback` címre irányít. Ha kell, a piactér bejelentkezteti a felhasználót a választott OAuth-szolgáltatóval.
2. A piactér egyszer használható, rövid életű (≤ 60 mp), a `client` és a `redirect` paraméterhez kötött **kódot** ad vissza a callbackre.
3. A fórum Workere **service bindinggel** váltja be a kódot (`env.ACCOUNT.fetch('https://account/internal/sso/redeem', …)`). Ez Cloudflare-en belüli hívás, publikus végpont és megosztott titok nélkül. Válasz: `{ sub, email?, display_name, avatar?, roles[] }`.
4. **Első látogatáskor a fiók automatikusan létrejön**: `bbs_user` sor a `sub` alapján (új `ext_sub TEXT UNIQUE` oszlop), `password = ''`. A meglévő sort a név és az avatar alapján frissíti; a név átírását a meglévő `backfillUsername` végzi (`admin/users.ts:42`).
5. A fórum **saját, host-only** sütit ad: `__Host-sid` (Secure, HttpOnly, SameSite=Lax, `Path=/`, nincs `Domain`). **Domain-szintű (`.compendiumnote.com`) süti nincs.**
6. Kijelentkezés: helyben `token_version + 1` és a munkamenetek törlése. Opcionálisan back-channel: a piactér a service bindingen jelzi a kijelentkezést vagy a tiltást.

**Szerepkör-leképezés:**

| Compendium-szerep | FreeIDX gid | Megjegyzés |
|---|---|---|
| `owner` / `admin` | 1 | Admin-step-up: a piactér `max_age=300` / `prompt=login` paramétere, az `admin_at` helyett |
| `forum_moderator` (globális) | 2 | |
| fórumonkénti moderátor | 4 + `bbs_forum.moduids` | **Helyben** kezelve (fórum-szintű döntés) |
| `member` | 101 | Az automatikus csoportlépés kivágva |
| `banned` (globális) | 7 | A helyi tiltás (`ban_scope`) **is** marad |

**Ami a FreeIDX auth-kódjából marad:**
- a `Viewer` alakja és a `loadViewer` hívási pontjai (~61 hely);
- a `loadViewer` belseje (`core/loaders.ts:340`) a `sid` → `bbs_session` ágat megtartja, a JWT-ágat törli;
- `bbs_user` mint helyi profil és idegenkulcs-horgony;
- `bbs_session` (munkamenet és „ki van online”), `token_version`;
- tiltás (`core/ban.ts`, `middleware/ban.ts`), `core/access.ts` és a csoport-jogmátrix;
- CSRF (`__Host-csrf` előtaggal) és Turnstile a posztolásra.

**Ami megy:**
- `core/auth/{index,jwt,admin}.ts`, a `validate.ts` jelszó-része;
- `modules/auth/routes.ts`, a logout kivételével;
- `changePassword`, az admin felhasználó-jelszó mezők, `bbs_email_code`, az e-mail fiókkészlet;
- `shared/md5.ts`, a frontend login/register/reset oldalai és az `AdminLoginModal`;
- kb. **850 backend + 1 230 frontend + 1 030 e-mail sor**.

**Csapda (kötelező):**
- Az `edge.ts:116` `PERSONAL_COOKIE` mintáját át kell írni az új sütinévre, különben a belépett felhasználó gyorsítótárazott vendégoldalt kap.
- A `SECRETS_MASTER_KEY` explicit legyen, mielőtt a `JWT_SECRET` megszűnik.
- A piactér oldalán új munka: `/auth/authorize`, `/internal/sso/redeem`, és a `client` + `redirect` fehérlista.

---

## 6. Elhelyezés: `compendiumnote.com/forum*` vagy `forum.compendiumnote.com`

| Szempont | `/forum*` (Worker route a piactér mellett) | `forum.compendiumnote.com` (custom domain) |
|---|---|---|
| **Origin-izoláció** | **Közös origin a piactérrel**: egy fórum-XSS (S1, I1) azonnal a piactér nevében fut, és eléri az ottani munkamenetet, CSRF-tokent és localStorage-ot | Külön origin; egy fórum-hiba nem lesz piactér-hiba |
| Sütik | Ugyanazon a hoston közös a névtér (`sid`, `csrf` ütközhet); `Path=/forum` sütik is látszanak a `/`-ből szkriptből | Host-only `__Host-` sütik, nincs ütközés |
| CSP | Egy közös CSP-t kellene egyeztetni két alkalmazásra (vagy útvonalanként külön, de ugyanaz az origin) | Saját, szigorú CSP |
| Gyorsítótár | A fórum edge-cache-kulcsai a piactér útvonalai mellett élnek; a `/api/*`, `/files/*`, `/assets/*` **ütközik** a piactérrel | Tiszta kulcstér |
| Átalakítási munka | A SPA a gyökérre épül: Vite `base`, React Router `basename`, minden `/api`-hívás és a `run_worker_first` minták átírása, a prerender és a sitemap URL-jei. **M–L** | Nulla |
| SEO | Domain-erő közös (enyhe előny) | Külön aldomain (a Google jól kezeli) |

**Ajánlás: `forum.compendiumnote.com`** (Workers Custom Domain) `__Host-` sütikkel és saját CSP-vel. Az SSO a §5 szerinti kódcserével és service bindinggel működik, domain-szintű süti nélkül.

---

## 7. Méretezés (D1: 10 GB adatbázisonként)

**Modell.**
- Egy poszt átlagosan ~1,2 KB nyers szöveg. **Kétszer** tárolódik (`message` + `message_fmt`, `schema.sql:289-303`), ehhez jön a sor-overhead és 4 index a `bbs_post`-on, a `bbs_mypost`, és témánként (~10%) a `bbs_thread` sor. Ez **~3 KB/poszt**; hosszú, kódos posztokkal 6 KB.
- Mért kiindulás: az üres séma kb. 0,57 MB.

| Havi poszt | Havi növekedés (3 KB / 6 KB) | Éves | 10 GB elérése (3 KB / 6 KB) | Teendő |
|---|---|---|---|---|
| **5 000** | 15 / 30 MB | 0,18 / 0,36 GB | ~55 / ~27 év | Nincs |
| **50 000** | 150 / 300 MB | 1,8 / 3,6 GB | **~5,5 / ~2,8 év** | A 2. évben archiválási terv |
| **500 000** | 1,5 / 3 GB | 18 / 36 GB | **~6,5 / ~3,3 hónap** | Már induláskor felosztás |

**Az archiválás vagy felosztás sorrendje (7 GB-os riasztási küszöbnél):**
1. **Duplikáció megszüntetése**: csak a `message_fmt` marad D1-ben (a nyers bemenet az S1 miatt amúgy sem kell), ez ~−45%.
2. **Hideg archív**: ami N hónapja inaktív, annak teste R2-be kerül JSON-ként (a SEO-prerender már ott tárol HTML-t), a D1-ben csak a metaadat marad.
3. **Idő szerinti felosztás**: `forum-db-YYYY` csak olvasható évkönyvek, és egy kis router-réteg a `tid` tartományokra.
4. **Keresés**: a mostani `LIKE`-alapú, teljes táblás keresés (FTS nincs) már 50k/hó körül drága a D1 sorolvasás-kerete miatt. Érdemes **FTS5-re** vagy külső indexre áttérni.

**Megjegyzés:** a 10 GB a Workers Paid csomag korlátja; a Free csomagban 500 MB/adatbázis.

---

## 8. Becslés és ajánlás

**CC-körök** (egy kör ≈ egy fókuszált, draft PR-rel lezárt munkamenet):

| Kör | Tartalom | Becslés |
|---|---|---|
| R1 | **Audit-gyorsjavítások**: P1 (vagy azonnali no-op a fizetős mellékletre), S1 (admin-kivétel ki, nyers `message` szűrve), S2/S3 (`name`, `class` ki), A4 (`Secure` egységesen), U1–U3 (mágikus bájt, szűk lista, `nosniff`), Hono és React Router frissítés + regressziós tesztek | 1–2 |
| R2 | Kivágás: fizetés/VIP/rendelés, MCP, insert-code, hirdetések, legacy, `ed2k`, `.htm` | 2 |
| R3 | Kivágás: kredit/pont/rang/check-in/V (no-op, aztán törlés), séma-migráció | 2–3 |
| R4 | Biztonsági fejlécek + nonce-os CSP + `__Host-` sütik | 1 |
| R5 | SSO: a piactér `/auth/authorize` és `/internal/sso/redeem` végpontja, a fórum callbackje, automatikus felhasználó-létrehozás, szerep-leképezés, auth-kód és -UI törlése, `PERSONAL_COOKIE` | 2–3 |
| R6 | `hu-hu` locale, `en-us` tartalék nyelv, a felesleges nyelvek törlése | 1–2 |
| **Össz.** | | **≈ 9–13 kör** |

**GO / NO-GO: feltételes GO a forkra.**

**Miért GO:**
- Cloudflare-natív (Workers + D1 + KV + R2), ugyanaz a verem, mint a piactéré, így service binding, közös üzemeltetés és nulla szerver.
- A HTML-szűrő magja kiállta a 8 272 payloados próbát.
- Erős tesztkultúra (690 teszt), a kód-kommentek kifejezetten biztonságtudatosak.
- AGPL-3.0: a fork a közösségnek is visszaadható.

**A GO feltételei:**
1. R1 + R4 **az éles indulás előtt**;
2. a kredit/fizetés kivágása (R2–R3), vagy legalább P1 végleges javítása;
3. SSO (R5);
4. a felülvizsgálati tempó: az upstream gyakran commitol, kínai nyelvű changeloggal, és a karcsúsítás után a biztonsági javításokat **kézzel kell visszahordani**. Ehhez havi upstream-diff szemle kell.

**Mikor jobb a menedzselt Discourse** (pl. discourse.org hosting vagy Communiteq):
- ha nincs tartós, havi szintű fejlesztői kapacitás a fork karbantartására;
- ha érett anti-spam, trust levelek, moderációs sorok, e-mail digest és mobil élmény kell **azonnal**;
- ha a fórum üzletileg kritikus, és a fenti két hibához hasonló, egy nap alatt talált súlyos hibák kockázata nem vállalható.

A Discourse a **DiscourseConnect**-tel ugyanúgy a Compendium-fiókra köthető (ugyanazon a `/auth/authorize` mintán), és szintén `forum.`-aldomainen fut. Hátránya a havi díj, a nem Cloudflare-natív üzemeltetés és a kisebb testreszabhatóság.

---

## Mellékletek

- `CLAUDE.md`: a fork szabályai (main = upstream-tükör, `cn/…` + draft PR, csak workers.dev staging, `forum-staging-` előtag, titkok stdin-ről).
- `scripts/cn/forum-staging-config.sh`: a staging-konfiguráció generátora.
- `scripts/cn/lib.mjs`, `scripts/cn/staging-probe.mjs`: mérés és élő PoC-k (P1, S1).
- `scripts/cn/rotate-default-admin.mjs`: HTTP-alapú alap-admin forgatás (a sandboxban a D1-es út kellett, §2).
- `scripts/cn/xss-corpus.mjs`, `scripts/cn/xss-harness.mjs`: a szűrő próbája Chromiumban.
- `docs/cn/xss-result.json`, `docs/cn/staging-probe-result.json`: nyers eredmények.
- `docs/cn/img/poc-clobber-dos.png`, `docs/cn/img/poc-class-overlay.png`: képernyőképek.

### A staging állapota
- **Fut**: <https://forum-staging.ph1st.workers.dev>. Az alap-admin jelszava ismeretlen, admint a §2 SQL-jével lehet adni.
- **Tartalma**:
  - ~8 teszt-felhasználó (`cn-*@staging.invalid`, véletlen, eldobott jelszavakkal);
  - teszt-témák, ebből a PoC-k: **tid 6** (élesített XSS-minta, csak a `document.title`-t írja át), **tid 7** (clobbering, az oldal nem töltődik be), **tid 8** (átfedés);
  - mellékletek az R2-ben.
- **Cron**: a feltöltött három időzítés (5 perc / óránként / naponta) fut; ez a staging-erőforrásokat terheli csak.
