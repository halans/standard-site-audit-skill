---
name: standard-site-audit
description: Audit, report on, and fix AT Protocol long-form publishing built on the standard.site (site.standard) lexicons. Use when checking, validating, debugging or improving a standard.site implementation, or when blog posts are not appearing in atproto readers, search, or Bluesky link cards. Verifies .well-known and document link tags, enumerates every record, checks field coverage and dead paths, generates a prioritised improvement report, and applies fixes — backfilling textContent, setting showInDiscover, uploading icons and themes, and pruning records pointing at 404s.
license: MIT
---

# standard.site audit and remediation

Three stdlib-only Python scripts. No pip install.

| Script | Auth | Writes? |
|---|---|---|
| `scripts/audit.py` | none | never |
| `scripts/report.py` | none | local files only |
| `scripts/remediate.py` | app password | yes, guarded |

## Workflow

```bash
# 1. audit (read-only)
python3 scripts/audit.py example.com --check-links --json findings.json

# 2. report
python3 scripts/report.py findings.json -o report.md
python3 scripts/report.py findings.json -o report.html --format html

# 3. fix
export STANDARD_APP_PASSWORD=xxxx-xxxx-xxxx-xxxx
python3 scripts/remediate.py example.com textcontent --dry-run
python3 scripts/remediate.py example.com textcontent
```

`audit.py` exits `1` on any ERROR finding, so it drops straight into CI.

Always run the audit before proposing fixes, and always show a `--dry-run` before writing.

## What standard.site is

Four community lexicons for long-form publishing on atproto, created by the developers of Leaflet, pckt.blog and Offprint:

| Lexicon | Describes |
|---|---|
| `site.standard.publication` | A blog — `url` and `name` required; `icon`, `description`, `basicTheme`, `labels`, `preferences` optional |
| `site.standard.document` | A post — `site`, `title`, `publishedAt` required; `path`, `description`, `textContent`, `content`, `coverImage`, `tags`, `bskyPostRef`, `contributors`, `links`, `labels`, `updatedAt` optional |
| `site.standard.graph.subscription` | Following a publication |
| `site.standard.graph.recommend` | Endorsing a document |

Verification is bidirectional:

- `GET https://domain/.well-known/site.standard.publication` returns the publication AT-URI. **Authoritative.**
- Each page carries `<link rel="site.standard.document" href="at://…">` proving it belongs to that record.
- A `<link rel="site.standard.publication">` hint may also appear; the spec says treat it as a discovery convenience only.

---

## Size limits — read before backfilling

A recurring confusion: **`textContent` is a string field, not a blob.** The 1 MB blob limit applies to `icon` and `coverImage`, which are genuine blobs with a `ref`/`mimeType`/`size` shape. `textContent` is inline UTF-8 in the record and is bounded by different rules.

| Limit | Value | Applies to |
|---|---|---|
| `MAX_CBOR_RECORD_SIZE` | 1 MiB (1,048,576 B) | the whole DAG-CBOR record |
| `MAX_RECORD_STRING_LEN` | 1 MiB | any single string field |
| Lexicon `maxLength` on `textContent` | **none** | — |
| Blob size | ~1 MB | `icon`, `coverImage` only |

The lexicon puts no explicit ceiling on `textContent` — `title` is capped at 5000, `description` at 30000, but `textContent` is unconstrained by the schema and bounded only by the protocol.

**The guidance is much stricter than the cap.** atproto's data-validation guide says to keep individual records to "a few dozen KBytes," and that if you need more — *"even text data"* — you should use a blob instead. Two reasons this matters beyond the hard limit:

- Every record is broadcast on the firehose to every relay and consumer. A fat record is a fat broadcast to the entire network. `subscribeRepos` caps `#commit` block size at 2,000,000 bytes, so a single 1 MiB record monopolises a commit.
- Some PDS implementations enforce well below 1 MiB. Do not design for the ceiling.

**In practice this is rarely a problem for prose.** Measured across 119 real blog posts, the largest complete record came to ~43 KB — roughly 24x under the cap. A typical post lands between 1 KB and 25 KB. You would need something on the order of a short book in one post to approach the limit.

**Bytes, not characters.** The cap is on encoded length. 60,000 characters of ASCII is ~60 KB, but 60,000 characters of CJK is ~180 KB — three times larger for the same character count. `remediate.py` therefore applies `--max-bytes` (default 100,000) as the authoritative budget, trimming at a word boundary and never splitting a multi-byte sequence. It also computes the assembled record size, warns above 120 KB, and skips anything that would still exceed 900 KB rather than letting the PDS reject it mid-batch.

If a genuinely enormous document needs full text in the record, put the body in a blob and reference it through the `content` union, leaving `textContent` as a truncated plaintext extract for indexers.

---

## audit.py

1. Fetch `/.well-known/site.standard.publication`, validate it parses as a publication AT-URI.
2. Resolve the DID at `plc.directory`, extract `#atproto_pds`, compare `alsoKnownAs` to the domain.
3. `getRecord` the publication; check required and recommended fields.
4. `listRecords` every document, paginating fully.
5. Check required fields, pointer hygiene, coverage, future dates, duplicate paths, empty-string descriptions.
6. With `--check-links`, fetch pages concurrently and confirm each resolves and carries a record-matching tag.

| Flag | Effect |
|---|---|
| `--check-links` | Fetch live pages; detect dead paths, soft 404s, missing or mismatched link tags |
| `--sample N` | Cap pages fetched per site (strided across the archive, not the first N) |
| `--workers N` | Concurrency, default 8 |
| `--json PATH` | Write structured findings (required input for `report.py`) |
| `--quiet` | Suppress console output |

Accepts multiple domains in one invocation.

### Finding codes

**Tier 0 — Blocking.** `WELLKNOWN_UNREACHABLE`, `WELLKNOWN_INVALID`, `DID_UNRESOLVABLE`, `NO_PDS`, `PUB_RECORD_MISSING`, `PUB_NO_URL`, `PUB_NO_NAME`, `DOC_MISSING_SITE`, `DOC_MISSING_TITLE`, `DOC_MISSING_PUBLISHEDAT`

**Tier 1 — Critical.** `DOC_NO_TEXTCONTENT`, `LINK_DEAD`, `LINK_SOFT_404`, `LINK_TAG_MISSING`, `LINK_TAG_MISMATCH`, `DOC_PATH_WHITESPACE`, `DOC_PATH_NO_LEADING_SLASH`

**Tier 2 — High.** `PUB_NO_PREFERENCES`, `PUB_NO_SHOWINDISCOVER`, `PUB_DISCOVER_OFF`, `DOC_FUTURE_DATED`, `DOC_SITE_MISMATCH`, `DOC_DUPLICATE_PATH`

**Tier 3 — Medium.** `DOC_LOW_DESCRIPTION`, `DOC_LOW_TAGS`, `PUB_NO_ICON`, `PUB_NO_THEME`, `DOC_EMPTY_DESCRIPTION`, `DOC_NO_UPDATEDAT`, `PUB_URL_TRAILING_SLASH`, `HANDLE_MISMATCH`

**Tier 4 — Opportunity.** `DOC_NO_BSKYPOSTREF`, `DOC_NO_COVERIMAGE`, `DOC_NO_CONTENT`, `DOC_NO_CONTRIBUTORS`, `DOC_NO_LINKS`

Codes absent from `RULES` still render, defaulting to tier 3.

---

## report.py

Groups findings by tier across all audited sites. For each: headline, affected sites with counts, impact explanation, sample offenders, remediation. Leads with a comparison table.

- `--format markdown` (default) — for issues, PRs, docs
- `--format html` — self-contained styled page

Single-site reports use the audit's detailed messages as headlines; multi-site reports switch to neutral titles with per-site counts.

---

## remediate.py

Writes to the PDS. Authenticates with an **app password** (Settings → Privacy and security → App passwords), never an account password.

```bash
export STANDARD_HANDLE=example.com          # optional, defaults to <domain>
export STANDARD_APP_PASSWORD=xxxx-xxxx-xxxx-xxxx

python3 scripts/remediate.py <domain> <subcommand> [--dry-run] [--handle H] [--workers N]
```

Global flags come **after** the subcommand.

### Safety properties

These are deliberate. Preserve them if you modify the script.

- **`--dry-run` on every subcommand.** Does all the fetching and extraction, writes nothing.
- **Merge, never replace.** Updates spread the existing record and overwrite only managed fields, so `coverImage` blobs, `bskyPostRef`, `contributors`, `content`, `links` and `labels` survive.
- **Account check.** Refuses to run if the logged-in DID differs from the publication's DID.
- **Batched `applyWrites`,** 50 ops per call with exponential backoff and a 0.4s inter-batch pause. Roughly 20 calls for 1,000 records, comfortably inside PDS write limits.
- **Prune is conservative.** Requires `--yes`. Only deletes on confirmed HTTP 404/410 (across `--passes`, default 2) or structurally un-fetchable paths. Timeouts, connection errors and 5xx are inconclusive and never deleted — a flaky network must not be able to destroy records.

### `textcontent` — backfill plaintext bodies

Fetches each published page, extracts plaintext, writes it to `textContent`. Adds `updatedAt` where missing.

| Flag | Effect |
|---|---|
| `--limit N` | Process only N records — use for a cautious first pass |
| `--force` | Rewrite records that already have `textContent` |
| `--prefer-md` | Use the `text/markdown` alternate when the page advertises one (Hugo emits these); cleaner than parsing rendered HTML |
| `--max-bytes N` | UTF-8 byte budget, authoritative. Default 100,000 |
| `--max-chars N` | Character ceiling applied before the byte budget. Default 60,000 |
| `--min-chars N` | Skip pages extracting to less than this, default 120 |
| `--no-updated-at` | Don't touch `updatedAt` |

Extraction prefers `<article>`, then `<main>`, then `<body>`; strips script/style/nav/header/footer/aside; decodes entities; normalises whitespace.

**Scraping is the fallback, not the goal.** It picks up page chrome — bylines, "Table of Contents", theme switchers. Generating `textContent` at build time from the site generator's plaintext output is cleaner. Use this to repair an existing archive, then move generation into the build (see `references/`).

### `discover` — set the discovery flag

```bash
python3 scripts/remediate.py example.com discover --on     # default
python3 scripts/remediate.py example.com discover --off
```

Sets `preferences.showInDiscover`. No-ops if already correct. One boolean that decides whether the publication appears in discovery feeds; absent, every consumer applies its own default.

### `branding` — icon, theme, description

```bash
python3 scripts/remediate.py example.com branding \
  --icon ./icon-512.png \
  --theme '#0b7285,#ffffff,#1a1c1f,#ffffff' \
  --description "Notes on things"
```

`--theme` takes four hex colours in order: **accent, background, foreground, accentForeground**. Three- and six-digit hex both work. Icons must be square, ideally at least 256×256, under 1MB (png/webp/jpeg/svg/gif) — this *is* a real blob limit. Also trims a trailing slash from `url` if present.

### `prune` — delete records pointing at dead URLs

```bash
python3 scripts/remediate.py example.com prune --dry-run
python3 scripts/remediate.py example.com prune --yes
```

| Flag | Effect |
|---|---|
| `--yes` | Required to actually delete |
| `--passes N` | Confirm the 404 this many times, default 2 |
| `--include-scheduled` | Also delete future-dated records (default: skip) |

**The future-dated guard matters.** A record dated next month pointing at a 404 usually means the publish date is wrong, not that the post is dead — the generator correctly refused to build it. Deleting discards the record; fixing the date keeps it. Prune skips these and says so.

---

## Interpreting the big findings

**`DOC_NO_TEXTCONTENT` is almost always the top finding.** Most implementations wire verification correctly and then ship records containing only a title and description. Indexers run full-text and vector search over document text — with `textContent` empty they index roughly forty words per post instead of two thousand, so semantic search has nothing to match, reader apps render a link stub instead of the article, and Bluesky cards lose the reading-time estimate. Plaintext only: no markdown, no HTML. The separate `content` union carries rich formats.

**`LINK_DEAD` usually means records are generated out of band from the build.** The classic case is future-dated posts the generator refuses to build, with records pushed anyway. Recency-weighted rankers then float dead records above real posts. The structural fix is emitting records *from* the build, so a page that was never rendered cannot produce a record.

**Distinguish SEO from findability when reporting.** These records are invisible to Google — `at://` URIs are never crawled, and neither `.well-known` nor the `rel` tags are ranking signals. What they buy is push-based distribution: records hit the firehose on write and indexers see them within seconds. Never let a reader infer a Google ranking benefit that does not exist.

## Recommended order

1. `prune --dry-run`, fix slugs, then `prune --yes`
2. `discover --on`
3. `branding` for any publication missing icon or theme
4. `textcontent` — smallest site first, to validate extraction quality before committing to a large archive
5. Move record generation into the build
6. `audit.py` in CI

## CI usage

```bash
python3 scripts/audit.py example.com --check-links --sample 100 --quiet --json findings.json || {
  python3 scripts/report.py findings.json -o report.md
  echo "standard.site audit failed"; exit 1
}
```

## references/

Optional build-time generation for Hugo, which removes the whole class of bugs that `prune` exists to clean up:

- `hugo-standard.json.json` — custom output format emitting every rendered page as a document payload, with `textContent` from `.Plain`. Save as `layouts/_default/standard.json.json`.
- `hugo-standard-site-head.html` — partial emitting the verification link tags. Save as `layouts/partials/standard-site-head.html`.
- `sync-standard.mjs` — Node reconciler that diffs `public/standard.json` against the PDS (create/update/prune) and can emit the path-to-rkey map the partial needs.

## Requirements

Python 3.8+, stdlib only. Outbound HTTPS to the target domain, `plc.directory`, `public.api.bsky.app`, and the resolved PDS host. The `references/` reconciler additionally needs Node 18+.
