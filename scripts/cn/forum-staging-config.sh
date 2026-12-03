#!/usr/bin/env bash
# Compendium Note · forum STAGING config generator (cn/step0).
# Builds apps/api/wrangler.forum-staging.toml (git-ignored) from wrangler.toml:
#   - Worker name forum-staging, workers.dev only, no routes / custom domains
#   - bindings point at forum-staging-db / forum-staging-cache / forum-staging-files
# Resource IDs are looked up by name (no IDs committed). Needs CLOUDFLARE_API_TOKEN in env.
set -euo pipefail
cd "$(dirname "$0")/../../apps/api"
export WRANGLER_SEND_METRICS=false
D1=$(npx wrangler d1 list --json 2>/dev/null | node -e 'let s="";process.stdin.on("data",c=>s+=c).on("end",()=>{const h=JSON.parse(s).find(x=>x.name==="forum-staging-db");process.stdout.write(h?h.uuid:"")})')
KV=$(npx wrangler kv namespace list 2>/dev/null | node -e 'let s="";process.stdin.on("data",c=>s+=c).on("end",()=>{const h=JSON.parse(s).find(x=>x.title==="forum-staging-cache");process.stdout.write(h?h.id:"")})')
[ -n "$D1" ] && [ -n "$KV" ] || { echo "missing forum-staging-db / forum-staging-cache" >&2; exit 1; }
sed -E \
  -e 's|^name = "freeidx-api"|name = "forum-staging"\nworkers_dev = true\npreview_urls = false|' \
  -e 's|^database_name = "freeidx"|database_name = "forum-staging-db"|' \
  -e "s|^database_id = .*|database_id = \"$D1\"\nmigrations_dir = \"migrations\"|" \
  -e "s|^id = .*|id = \"$KV\"|" \
  -e 's|^bucket_name = "freeidx-files"|bucket_name = "forum-staging-files"|' \
  wrangler.toml > wrangler.forum-staging.toml
grep -nE '^(name|workers_dev|preview_urls|database_name|database_id|id|bucket_name|route|routes)' wrangler.forum-staging.toml
