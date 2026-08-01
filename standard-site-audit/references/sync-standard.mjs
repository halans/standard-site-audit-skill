#!/usr/bin/env node
/**
 * sync-standard.mjs — reconcile a build-time standard.json against your PDS.
 *
 *   export STANDARD_HANDLE=halans.com
 *   export STANDARD_APP_PASSWORD=xxxx-xxxx-xxxx-xxxx
 *
 *   hugo --minify
 *   node sync-standard.mjs ./public/standard.json --dry-run
 *   node sync-standard.mjs ./public/standard.json
 *   node sync-standard.mjs ./public/standard.json --emit-rkeys > data/standard_rkeys.json
 *
 * Because the input only contains pages Hugo actually rendered, this structurally
 * cannot publish a record for a page that doesn't exist — which is what produced
 * the future-dated 404s in the first place.
 *
 * Records are matched to pages by `path`. Anything in the repo whose path is no
 * longer in the build is reported, and deleted only with --prune.
 */

const HANDLE = process.env.STANDARD_HANDLE;
const PASSWORD = process.env.STANDARD_APP_PASSWORD;
const argv = process.argv.slice(2);
const file = argv.find((a) => !a.startsWith("--"));
const DRY = argv.includes("--dry-run");
const PRUNE = argv.includes("--prune");
const EMIT = argv.includes("--emit-rkeys");
const BATCH = 50;

if (!HANDLE) { console.error("Set STANDARD_HANDLE."); process.exit(2); }
if (!file && !EMIT) { console.error("usage: node sync-standard.mjs ./public/standard.json [--dry-run] [--prune]"); process.exit(2); }

const log = (...a) => EMIT ? console.error(...a) : console.log(...a);

const j = async (u, opt) => {
  const r = await fetch(u, { signal: AbortSignal.timeout(30000), ...opt });
  const t = await r.text();
  if (!r.ok) throw new Error(`${r.status} — ${t.slice(0, 300)}`);
  return t ? JSON.parse(t) : {};
};

const { did } = await j(`https://public.api.bsky.app/xrpc/com.atproto.identity.resolveHandle?handle=${HANDLE}`);
const plc = await j(`https://plc.directory/${did}`);
const pds = plc.service.find((s) => s.id === "#atproto_pds").serviceEndpoint;

const pubRkey = (await (await fetch(`https://${HANDLE}/.well-known/site.standard.publication`)).text()).trim().split("/").pop() || "self";
const pubUri = `at://${did}/site.standard.publication/${pubRkey}`;

// existing records
let recs = [], cursor;
do {
  const p = await j(`${pds}/xrpc/com.atproto.repo.listRecords?repo=${did}&collection=site.standard.document&limit=100${cursor ? "&cursor=" + cursor : ""}`);
  recs = recs.concat(p.records || []); cursor = p.cursor;
} while (cursor);

const byPath = new Map(recs.filter((r) => r.value.path).map((r) => [r.value.path, r]));

if (EMIT) {
  const out = {};
  for (const [p, r] of byPath) out[p] = r.uri.split("/").pop();
  console.log(JSON.stringify(out, null, 2));
  log(`emitted ${Object.keys(out).length} path→rkey mappings`);
  process.exit(0);
}

const { readFile } = await import("node:fs/promises");
const build = JSON.parse(await readFile(file, "utf8"));
const pages = build.documents || [];
log(`${pages.length} pages in build, ${recs.length} records in repo\n`);

const stable = (v) => JSON.stringify(v, Object.keys(v).sort().filter((k) => k !== "$type"));
const creates = [], updates = [];

for (const p of pages) {
  const value = {
    $type: "site.standard.document",
    site: pubUri,
    path: p.path,
    title: p.title,
    publishedAt: p.publishedAt,
    ...(p.description ? { description: p.description } : {}),
    ...(p.tags?.length ? { tags: p.tags } : {}),
    ...(p.textContent ? { textContent: p.textContent } : {}),
    ...(p.updatedAt ? { updatedAt: p.updatedAt } : {}),
  };
  const existing = byPath.get(p.path);
  if (!existing) { creates.push({ $type: "com.atproto.repo.applyWrites#create", collection: "site.standard.document", value }); continue; }
  // preserve fields we don't generate (coverImage blob, bskyPostRef, contributors…)
  const merged = { ...existing.value, ...value };
  if (stable(merged) !== stable(existing.value)) {
    updates.push({ $type: "com.atproto.repo.applyWrites#update", collection: "site.standard.document", rkey: existing.uri.split("/").pop(), value: merged });
  }
}

const buildPaths = new Set(pages.map((p) => p.path));
const orphans = recs.filter((r) => r.value.path && !buildPaths.has(r.value.path));

log(`create  ${creates.length}`);
log(`update  ${updates.length}`);
log(`orphan  ${orphans.length}${orphans.length && !PRUNE ? "  (pass --prune to delete)" : ""}`);
orphans.slice(0, 15).forEach((r) => log(`          ${r.value.path}`));

const deletes = PRUNE ? orphans.map((r) => ({ $type: "com.atproto.repo.applyWrites#delete", collection: "site.standard.document", rkey: r.uri.split("/").pop() })) : [];
const all = [...creates, ...updates, ...deletes];

if (DRY) { log("\nDry run — nothing written."); process.exit(0); }
if (!all.length) { log("\nIn sync."); process.exit(0); }
if (!PASSWORD) { console.error("Set STANDARD_APP_PASSWORD to write."); process.exit(2); }

const s = await j(`${pds}/xrpc/com.atproto.server.createSession`, {
  method: "POST", headers: { "content-type": "application/json" },
  body: JSON.stringify({ identifier: HANDLE, password: PASSWORD }),
});
const auth = { authorization: `Bearer ${s.accessJwt}` };

log(`\nWriting ${all.length} operations…`);
for (let b = 0; b < all.length; b += BATCH) {
  const chunk = all.slice(b, b + BATCH);
  for (let attempt = 1; ; attempt++) {
    try {
      await j(`${pds}/xrpc/com.atproto.repo.applyWrites`, {
        method: "POST", headers: { "content-type": "application/json", ...auth },
        body: JSON.stringify({ repo: did, writes: chunk }),
      });
      log(`  ${Math.min(b + BATCH, all.length)}/${all.length}`);
      break;
    } catch (e) {
      if (attempt >= 4) throw e;
      await new Promise((r) => setTimeout(r, 2000 * attempt));
    }
  }
  await new Promise((r) => setTimeout(r, 400));
}
log("Done.");
