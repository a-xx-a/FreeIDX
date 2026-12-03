# CLAUDE.md — Compendium Note fork of FreeIDX (forum thread)

This fork (`a-xx-a/FreeIDX`, upstream `FreeIDX/FreeIDX`, AGPL-3.0) is evaluated as the base of the
Compendium Note community forum. These rules bind every Claude Code session working in this repository.

## Branches and merges
- `main` is a mirror of upstream. **Never push to `main`.**
- All work happens on `cn/…` branches, delivered as **draft PRs**. Merge only on the owner's explicit word.
- Keep the upstream `AGENTS.md` block untouched (turbo re-adds it).

## Cloudflare
- **Staging only, workers.dev only.** No routes, custom domains or DNS changes.
- Every resource is named with the `forum-staging-` prefix (Worker `forum-staging`, D1 `forum-staging-db`,
  KV `forum-staging-cache`, R2 `forum-staging-files`). Generate the config with
  `scripts/cn/forum-staging-config.sh` (writes the git-ignored `apps/api/wrangler.forum-staging.toml`).
- Destructive calls (delete, drop, overwrite) only on your own `forum-staging-*` resources.
  Never touch other resources in the account (e.g. `compendium-*`, `egregor-*`).
- The API token never goes into a file, log, commit or PR.

## Secrets
- Runtime secrets only via `wrangler secret put <NAME> -c apps/api/wrangler.forum-staging.toml`, value on **stdin**
  (generated and piped, never echoed).
- The README's published default admin (`admin@admin.com` / `1`) must be rotated immediately after seeding to an
  unrecoverable random value; never write the value down. Grant admin to a real account with an explicit
  `UPDATE bbs_user SET gid = 1 WHERE email = '…'` on the staging D1.

## When access is missing
- STOP and state exactly what is needed: a direct link or a copy-pasteable command.

## Language
- Reports for the owner: Hungarian, informal (tegező). Code, comments and commit messages: English.
