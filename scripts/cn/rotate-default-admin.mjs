// Replace the README's published default admin password (admin@admin.com / "1") with a random
// value that is never printed or stored. Afterwards nobody knows it; grant admin to a real account
// with an explicit SQL UPDATE instead (see docs/cn/STEP0_REPORT.md).
// Usage: node scripts/cn/rotate-default-admin.mjs https://forum-staging.<sub>.workers.dev
import { Client, md5, TURNSTILE_DUMMY, ephemeralPassword } from './lib.mjs';

const base = process.argv[2];
if (!base) { console.error('usage: rotate-default-admin.mjs <base-url>'); process.exit(2); }
const c = new Client(base);
await c.primeCsrf();
const login = await c.req('POST', '/api/auth/login', { account: 'admin@admin.com', password: md5('1'), turnstileToken: TURNSTILE_DUMMY });
if (login.json?.code !== 0) { console.log(`default login rejected (code=${login.json?.code}) -> already rotated?`); process.exit(0); }
console.log(`default login OK (upgradeNeeded=${login.json?.data?.upgradeNeeded}); rotating...`);
const r = await c.req('POST', '/api/user/password', { oldPassword: md5('1'), newPassword: md5(ephemeralPassword()) });
console.log(`rotate: HTTP ${r.status} code=${r.json?.code}`);
const again = await new Client(base).req('POST', '/api/auth/login', { account: 'admin@admin.com', password: md5('1'), turnstileToken: TURNSTILE_DUMMY });
console.log(`re-login with default password now: code=${again.json?.code} (expect != 0)`);
process.exit(r.json?.code === 0 && again.json?.code !== 0 ? 0 : 1);
