#!/usr/bin/env python3
"""
report.py — turn audit.py JSON into a prioritised improvement report.

    python3 audit.py a.com b.com --check-links --json findings.json
    python3 report.py findings.json -o report.md
    python3 report.py findings.json -o report.html --format html

Every finding code maps to a priority tier, an explanation of the downstream
impact, and a concrete remediation. Unmapped codes still surface, so the report
degrades gracefully as audit.py grows new checks.
"""

import argparse
import html as html_mod
import json
from datetime import datetime, timezone

# ── priority model ──────────────────────────────────────────────────────────
# tier: 0 = blocks the protocol working at all … 4 = upside you're leaving unused
TIERS = {
    0: ("Blocking", "Standard.site is not functioning for this site until these are fixed."),
    1: ("Critical", "Your records exist but are not doing their job."),
    2: ("High", "Cheap fixes with outsized effect on reach."),
    3: ("Medium", "Presentation and metadata quality."),
    4: ("Opportunity", "Capabilities in the spec you have not adopted yet."),
}

RULES = {
    # ── tier 0 ──
    "WELLKNOWN_UNREACHABLE": (0, "Nothing can verify that this domain owns its publication record. Consumers following the spec will reject the publication outright.", "Serve the publication AT-URI as plain text at /.well-known/site.standard.publication."),
    "WELLKNOWN_INVALID": (0, "The verification endpoint responds but does not return a publication AT-URI, so verification fails the same way a missing file would.", "Return exactly `at://<did>/site.standard.publication/<rkey>` with no markup or trailing content."),
    "DID_UNRESOLVABLE": (0, "The DID in your verification file cannot be resolved, so no consumer can locate your PDS.", "Confirm the DID is correct and still registered at plc.directory."),
    "NO_PDS": (0, "The DID document has no PDS service entry, so records cannot be fetched.", "Repair the DID document's #atproto_pds service entry."),
    "PUB_RECORD_MISSING": (0, "Your .well-known points at a publication record that does not exist. Verification fails for every document.", "Recreate the publication record at that rkey, or update .well-known to the record that actually exists."),
    "PUB_NO_URL": (0, "`url` is required. Without it, no document path can be resolved to a real page.", "Add `url` to the publication record, without a trailing slash."),
    "PUB_NO_NAME": (0, "`name` is required and is what every reader app displays.", "Add `name` to the publication record."),
    "DOC_MISSING_SITE": (0, "Documents without `site` are orphaned from your publication.", "Set `site` to your publication AT-URI on every document."),
    "DOC_MISSING_TITLE": (0, "`title` is required and is the only text most consumers show.", "Backfill `title` on the affected records."),
    "DOC_MISSING_PUBLISHEDAT": (0, "`publishedAt` is required and drives ordering everywhere.", "Backfill `publishedAt` on the affected records."),

    # ── tier 1 ──
    "DOC_NO_TEXTCONTENT": (1, "This is usually the single highest-leverage gap. Search indexers run full-text and vector search over document text — with `textContent` empty they are indexing your titles and nothing else, so semantic search has almost nothing to match. Reader apps can only render a link stub instead of your article, and Bluesky cards lose the reading-time estimate.", "Populate `textContent` with a plaintext rendering of the body — no markdown, no HTML. Generate it at build time from your SSG's plaintext output rather than scraping your own pages, which drags in nav and footer chrome."),
    "LINK_DEAD": (1, "These records advertise URLs that do not resolve. Any reader app surfacing them sends a visitor to a dead page, and your publication absorbs the credibility hit.", "Delete the orphaned records, or fix the paths. Most often this is records published for pages the site generator never built — gate record creation on the page existing in your build output."),
    "LINK_SOFT_404": (1, "These pages return HTTP 200 but canonicalise to a 404, so they look alive to a crawler while being dead to a reader.", "Either publish the real page or remove the record."),
    "LINK_TAG_MISSING": (1, "Without the document link tag, a spec-following consumer cannot confirm the page belongs to the record, so the document is unverifiable even though the publication verifies.", "Emit <link rel=\"site.standard.document\" href=\"at://…\"> in the head of every post template."),
    "LINK_TAG_MISMATCH": (1, "The page claims a different record than the one that points at it. Verification actively fails rather than being merely absent.", "Regenerate the path-to-rkey mapping your templates use; it has drifted from the repo."),
    "DOC_PATH_WHITESPACE": (1, "A path containing whitespace cannot resolve. This is a slug typo that has been published to the network.", "Fix the slug, republish the page, and update or recreate the record."),
    "DOC_PATH_NO_LEADING_SLASH": (1, "Paths are concatenated onto the publication `url`. Without a leading slash the resulting URL is malformed.", "Prepend a slash to every `path`."),

    # ── tier 2 ──
    "PUB_NO_PREFERENCES": (2, "`showInDiscover` decides whether your publication appears in discovery feeds. With the field absent, every consumer applies its own default — some will include you, some will not.", "Set `preferences.showInDiscover` explicitly. One write per publication, and it removes ambiguity from every downstream aggregator at once."),
    "PUB_NO_SHOWINDISCOVER": (2, "A `preferences` object exists but leaves discovery undeclared.", "Add `showInDiscover` explicitly."),
    "PUB_DISCOVER_OFF": (2, "You are explicitly opted out of discovery feeds.", "Set `showInDiscover` to true unless this is deliberate."),
    "DOC_FUTURE_DATED": (2, "Recency-weighted rankers boost recent documents. Future-dated records therefore outrank your real posts indefinitely — and usually point at pages the generator refused to build.", "Stop emitting records for unpublished pages, and correct the dates on any that are genuinely wrong."),
    "DOC_SITE_MISMATCH": (2, "These documents claim a different publication, so they will not be grouped with the rest of your writing.", "Point `site` at this publication's AT-URI."),
    "DOC_DUPLICATE_PATH": (2, "Two records claim the same URL. Consumers will show duplicates and verification becomes ambiguous.", "Delete the stale record in each pair."),

    # ── tier 3 ──
    "DOC_NO_DESCRIPTION": (3, "`description` is the snippet in Bluesky link cards and search results. Without it your posts render as a bare title.", "Backfill from an excerpt or your SSG's summary."),
    "DOC_LOW_DESCRIPTION": (3, "Most of your posts render as a bare title in cards and search results.", "Fall back to an auto-generated summary where you have not written one by hand."),
    "DOC_LOW_TAGS": (3, "Tags feed topic browsing and tag search across reader apps.", "Map your existing taxonomy onto `tags` at build time."),
    "PUB_NO_ICON": (3, "The publication renders unbranded everywhere it appears.", "Upload a square icon of at least 256x256, under 1MB."),
    "PUB_NO_THEME": (3, "Consumers fall back to their own colours when displaying your content.", "Set `basicTheme` with accent, background, foreground and accentForeground."),
    "PUB_NO_DESCRIPTION": (3, "Reader apps show an empty subtitle under your publication name.", "Add a short `description`."),
    "DOC_EMPTY_DESCRIPTION": (3, "An empty string is worse than an absent field — consumers checking for presence render a blank snippet instead of falling back.", "Omit the key entirely when there is no description."),
    "DOC_NO_UPDATEDAT": (3, "Consumers cannot distinguish an edit from a republish, and will not re-index revisions.", "Set `updatedAt` whenever a post changes after publication."),
    "DOC_LOW_UPDATEDAT": (3, "Most posts give consumers no way to detect revisions.", "Set `updatedAt` from your generator's last-modified date."),
    "PUB_URL_TRAILING_SLASH": (3, "Consumers that do not trim will build document URLs containing a double slash.", "Remove the trailing slash from `url`."),
    "HANDLE_MISMATCH": (3, "The account handle does not match the publication domain. Legal, but it weakens the intuitive link between author and site.", "Consider setting the handle to the publication domain."),
    "DOC_BAD_DATE": (3, "An unparseable timestamp will be dropped or misordered by consumers.", "Emit RFC 3339 / ISO 8601 timestamps."),

    # ── tier 4 ──
    "DOC_NO_BSKYPOSTREF": (4, "`bskyPostRef` links a document to a Bluesky post, which gives every article a comment thread you did not have to build.", "When you announce a post on Bluesky, write the resulting post's strong ref back into the record."),
    "DOC_NO_COVERIMAGE": (4, "Feeds and link cards fall back to a text-only presentation.", "Upload a cover image blob under 1MB per post."),
    "DOC_LOW_COVERIMAGE": (4, "Most posts render without a thumbnail in feeds.", "Extend cover images to the rest of the archive."),
    "DOC_NO_CONTENT": (4, "The `content` union carries a rich-format body so reader apps can render your post natively instead of linking out. It complements `textContent` rather than replacing it.", "Add a `$type`-tagged markdown entry alongside plaintext `textContent`."),
    "DOC_NO_CONTRIBUTORS": (4, "Co-authors, editors and translators are invisible.", "Populate `contributors` with DID and role where a post had more than one hand on it."),
    "DOC_NO_LINKS": (4, "Relationships to external resources go undeclared.", "Use the `links` union where a post responds to or extends something else."),
    "NO_DOCUMENTS": (4, "The publication record exists but has no documents.", "Publish document records for your posts."),
}


def tier_of(code):
    return RULES.get(code, (3, "", ""))[0]


TITLES = {
    "DOC_NO_TEXTCONTENT": "`textContent` is empty on every document",
    "DOC_NO_DESCRIPTION": "No document carries a `description`",
    "DOC_LOW_DESCRIPTION": "`description` coverage is low",
    "DOC_LOW_TAGS": "`tags` coverage is low",
    "DOC_NO_COVERIMAGE": "No document carries a `coverImage`",
    "DOC_LOW_COVERIMAGE": "`coverImage` coverage is low",
    "DOC_NO_UPDATEDAT": "No document carries `updatedAt`",
    "DOC_LOW_UPDATEDAT": "`updatedAt` coverage is low",
    "DOC_NO_BSKYPOSTREF": "`bskyPostRef` is unused",
    "DOC_NO_CONTENT": "The `content` union is unused",
    "DOC_NO_CONTRIBUTORS": "`contributors` is unused",
    "DOC_NO_LINKS": "The `links` union is unused",
    "DOC_FUTURE_DATED": "Future-dated documents",
    "DOC_PATH_WHITESPACE": "Whitespace in document paths",
    "DOC_EMPTY_DESCRIPTION": "Empty-string descriptions",
    "DOC_DUPLICATE_PATH": "Duplicate document paths",
    "LINK_DEAD": "Records pointing at URLs that do not resolve",
    "LINK_SOFT_404": "Pages that canonicalise to a 404",
    "LINK_TAG_MISSING": "Pages missing the document link tag",
    "LINK_TAG_MISMATCH": "Link tags pointing at the wrong record",
    "PUB_NO_PREFERENCES": "`showInDiscover` is unset",
    "PUB_NO_ICON": "Publication has no `icon`",
    "PUB_NO_THEME": "Publication has no `basicTheme`",
    "PUB_NO_DESCRIPTION": "Publication has no `description`",
}


def humanize(code):
    """Fallback title for codes with no entry in TITLES."""
    return code.replace("DOC_", "").replace("PUB_", "").replace("LINK_", "") \
               .replace("_", " ").capitalize()


def headline_for(code, entries, multi):
    """Single site → use the audit's own message. Multiple → a neutral title."""
    if not multi:
        return entries[0][1]["message"]
    return TITLES.get(code) or humanize(code)


def affects_for(entries):
    """'a.com (0/39), b.com (0/115)' when counts differ, else just the domains."""
    parts = []
    for domain, f in sorted(entries, key=lambda x: x[0]):
        c = f.get("count")
        parts.append(f"{domain} ({c})" if c is not None else domain)
    return ", ".join(parts)


def load(path):
    with open(path) as fh:
        data = json.load(fh)
    return data if isinstance(data, list) else [data]


def group(results):
    """Collect findings across sites, bucketed by tier then code."""
    buckets = {}
    for r in results:
        for f in r["findings"]:
            t = tier_of(f["code"])
            buckets.setdefault(t, {}).setdefault(f["code"], []).append((r["domain"], f))
    return buckets


# ── markdown ────────────────────────────────────────────────────────────────
def to_markdown(results):
    L = []
    now = datetime.now(timezone.utc).strftime("%d %B %Y")
    domains = ", ".join(r["domain"] for r in results)
    total_docs = sum(r["documents"]["total"] for r in results)
    errs = sum(len([f for f in r["findings"] if f["severity"] == "error"]) for r in results)
    warns = sum(len([f for f in r["findings"] if f["severity"] == "warn"]) for r in results)

    L += [f"# standard.site improvement report", "",
          f"**Sites:** {domains}  ",
          f"**Date:** {now}  ",
          f"**Corpus:** {total_docs:,} documents across {len(results)} publication(s)  ",
          f"**Findings:** {errs} error(s), {warns} warning(s)", ""]

    # scoreboard
    L += ["## Where each site stands", "",
          "| Metric | " + " | ".join(r["domain"] for r in results) + " |",
          "|---" * (len(results) + 1) + "|"]

    def row(label, fn):
        L.append(f"| {label} | " + " | ".join(str(fn(r)) for r in results) + " |")

    row("Publication", lambda r: r["publication"].get("name") or "—")
    row("Documents", lambda r: f"{r['documents']['total']:,}")
    row("Verification", lambda r: "ok" if r.get("publicationUri") else "FAILING")
    for field in ("textContent", "description", "tags", "coverImage", "updatedAt", "bskyPostRef"):
        row(f"`{field}`", lambda r, f=field: (
            f"{r['documents']['coverage'].get(f, {}).get('count', 0)}"
            f" ({r['documents']['coverage'].get(f, {}).get('pct', 0)}%)"
            if r["documents"]["coverage"].get(f) else "—"))
    row("`icon` / `basicTheme`", lambda r: (
        "both" if r["publication"].get("hasIcon") and r["publication"].get("hasTheme")
        else "neither" if not r["publication"].get("hasIcon") and not r["publication"].get("hasTheme")
        else "partial"))
    row("`showInDiscover`", lambda r: (r["publication"].get("preferences") or {}).get("showInDiscover", "unset"))
    row("Dead paths", lambda r: r["links"].get("dead", "not checked"))
    L.append("")

    # prioritised findings
    buckets = group(results)
    L += ["## What to fix, in priority order", ""]
    for tier in sorted(buckets):
        name, blurb = TIERS[tier]
        L += [f"### {name}", "", f"*{blurb}*", ""]
        for code, entries in buckets[tier].items():
            _, impact, fix = RULES.get(code, (tier, "", ""))
            headline = headline_for(code, entries, len(results) > 1)
            L += [f"#### {headline}", "", f"**Affects:** {affects_for(entries)}", ""]
            if impact:
                L += [impact, ""]
            samples = []
            for d, f in entries:
                for s in f["samples"][:6]:
                    samples.append(f"{d}  {s}" if len(results) > 1 else str(s))
            if samples:
                L += ["```"] + samples[:12] + ["```", ""]
            if fix:
                L += [f"**Fix:** {fix}", ""]

    L += ["---", "",
          "*Generated by the standard-site-audit skill. Audit is read-only; "
          "no records were modified.*", ""]
    return "\n".join(L)


# ── html ────────────────────────────────────────────────────────────────────
TIER_CLASS = {0: "t0", 1: "t1", 2: "t2", 3: "t3", 4: "t4"}


def to_html(results):
    e = html_mod.escape
    now = datetime.now(timezone.utc).strftime("%d %B %Y")
    total_docs = sum(r["documents"]["total"] for r in results)
    errs = sum(len([f for f in r["findings"] if f["severity"] == "error"]) for r in results)
    warns = sum(len([f for f in r["findings"] if f["severity"] == "warn"]) for r in results)
    buckets = group(results)

    rows = []

    def row(label, fn):
        rows.append("<tr><td class=m>" + label + "</td>" +
                    "".join(f"<td>{e(str(fn(r)))}</td>" for r in results) + "</tr>")

    row("Publication", lambda r: r["publication"].get("name") or "—")
    row("Documents", lambda r: f"{r['documents']['total']:,}")
    row("Verification", lambda r: "ok" if r.get("publicationUri") else "FAILING")
    for field in ("textContent", "description", "tags", "coverImage", "updatedAt", "bskyPostRef"):
        row(f"<code>{field}</code>", lambda r, f=field: (
            f"{r['documents']['coverage'].get(f, {}).get('count', 0)}"
            f" ({r['documents']['coverage'].get(f, {}).get('pct', 0)}%)"
            if r["documents"]["coverage"].get(f) else "—"))
    row("<code>showInDiscover</code>",
        lambda r: (r["publication"].get("preferences") or {}).get("showInDiscover", "unset"))
    row("Dead paths", lambda r: r["links"].get("dead", "not checked"))

    body = []
    for tier in sorted(buckets):
        name, blurb = TIERS[tier]
        body.append(f'<h2><span class="pill {TIER_CLASS[tier]}">{e(name)}</span></h2>'
                    f'<p class="blurb">{e(blurb)}</p>')
        for code, entries in buckets[tier].items():
            _, impact, fix = RULES.get(code, (tier, "", ""))
            sites = affects_for(entries)
            headline = headline_for(code, entries, len(results) > 1)
            samples = []
            for d, f in entries:
                for s in f["samples"][:6]:
                    samples.append(f"{d}  {s}" if len(results) > 1 else str(s))
            body.append('<div class="card">')
            body.append(f"<h3>{e(headline)}</h3>")
            body.append(f'<div class="affects">{e(sites)}</div>')
            if impact:
                body.append(f"<p>{e(impact)}</p>")
            if samples:
                body.append("<pre>" + e("\n".join(samples[:12])) + "</pre>")
            if fix:
                body.append(f'<div class="fix"><b>Fix</b> — {e(fix)}</div>')
            body.append("</div>")

    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>standard.site improvement report</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
:root{{--ink:#16171a;--mid:#5b6069;--faint:#8b909a;--line:#e5e5e2;--mono:'JetBrains Mono',monospace}}
*{{box-sizing:border-box}}
body{{margin:0;background:#fbfbfa;color:var(--ink);font:16px/1.6 Inter,system-ui,sans-serif;-webkit-font-smoothing:antialiased}}
.w{{max-width:900px;margin:0 auto;padding:0 6%}}
header{{background:#fff;border-bottom:1px solid var(--line);padding:3.5rem 0 2rem}}
h1{{font-size:2.3rem;letter-spacing:-.03em;margin:.3rem 0 .8rem;font-weight:700}}
.eyebrow{{font-family:var(--mono);font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:var(--faint)}}
.meta{{display:flex;gap:2rem;flex-wrap:wrap;font-family:var(--mono);font-size:12px;color:var(--mid);
 border-top:1px solid #f0f0ee;padding-top:1rem;margin-top:1.6rem}}
.meta b{{color:var(--ink)}}
table{{border-collapse:collapse;width:100%;font-size:13.5px;background:#fff;margin:2rem 0;
 border:1px solid var(--line);border-radius:9px;overflow:hidden}}
th,td{{text-align:left;padding:.6rem .9rem;border-bottom:1px solid #f0f0ee;white-space:nowrap}}
td.m{{font-weight:550}} tr:last-child td{{border-bottom:none}}
h2{{margin:3rem 0 .3rem;font-size:1.1rem}}
.pill{{font-family:var(--mono);font-size:11px;font-weight:600;letter-spacing:.08em;text-transform:uppercase;
 padding:.3rem .6rem;border-radius:5px}}
.t0{{background:#fce8e6;color:#a1160a}} .t1{{background:#fdeeed;color:#c02b23}}
.t2{{background:#fdf6e9;color:#a76a00}} .t3{{background:#eef3fc;color:#1a56b8}}
.t4{{background:#f2f2f0;color:#5b6069}}
.blurb{{color:var(--mid);font-size:14.5px;margin:.5rem 0 1.2rem}}
.card{{background:#fff;border:1px solid var(--line);border-radius:10px;padding:1.2rem 1.4rem;margin:1rem 0}}
.card h3{{margin:0 0 .3rem;font-size:1.02rem}}
.card p{{margin:.7rem 0;color:#3d424b;font-size:15px}}
.affects{{font-family:var(--mono);font-size:11.5px;color:var(--faint)}}
pre{{background:#17181c;color:#e6e6e6;border-radius:8px;padding:.85rem 1rem;overflow-x:auto;
 font-family:var(--mono);font-size:12.5px;line-height:1.6}}
.fix{{background:#eef8f1;border-left:3px solid #1a7f45;color:#14532d;padding:.7rem 1rem;
 border-radius:0 6px 6px 0;font-size:14.5px;margin-top:.9rem}}
code{{font-family:var(--mono);font-size:.88em;background:#f2f2ef;padding:.1em .35em;border-radius:4px}}
footer{{color:var(--faint);font-size:13px;padding:2.5rem 0 4rem;border-top:1px solid var(--line);margin-top:3rem}}
</style></head><body>
<header><div class="w">
<div class="eyebrow">Implementation audit</div>
<h1>standard.site improvement report</h1>
<div class="meta">
<span><b>{total_docs:,}</b> documents</span>
<span><b>{len(results)}</b> publication(s)</span>
<span><b>{errs}</b> errors</span>
<span><b>{warns}</b> warnings</span>
<span>{e(now)}</span>
</div></div></header>
<div class="w">
<table><tr><th>Metric</th>{''.join(f'<th>{e(r["domain"])}</th>' for r in results)}</tr>
{''.join(rows)}</table>
{''.join(body)}
<footer>Generated by the standard-site-audit skill. The audit is read-only; no records were modified.</footer>
</div></body></html>"""


def main():
    ap = argparse.ArgumentParser(description="Build an improvement report from audit.py JSON.")
    ap.add_argument("findings", help="JSON file written by audit.py --json")
    ap.add_argument("-o", "--out", default="-", help="output path, or - for stdout")
    ap.add_argument("--format", choices=["markdown", "html"], default="markdown")
    a = ap.parse_args()

    results = load(a.findings)
    text = to_html(results) if a.format == "html" else to_markdown(results)

    if a.out == "-":
        print(text)
    else:
        with open(a.out, "w") as fh:
            fh.write(text)
        print(f"Wrote {a.out} ({len(text):,} bytes)")


if __name__ == "__main__":
    main()
