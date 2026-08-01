#!/usr/bin/env python3
"""
audit.py — read-only health check for a site.standard (standard.site) publication
on the AT Protocol.

Stdlib only. No auth. Never writes anything.

    python3 audit.py example.com
    python3 audit.py example.com --check-links
    python3 audit.py example.com --check-links --sample 150 --json out.json
    python3 audit.py a.com b.com c.com --json all.json

Exit codes:  0 = no errors   1 = at least one ERROR finding   2 = usage/fatal
"""

import argparse
import concurrent.futures as cf
import json
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

UA = "standard-site-audit/1.0 (+https://standard.site)"
TIMEOUT = 25

AT_URI_RE = re.compile(
    r"^at://did:[a-z]+:[a-zA-Z0-9._:%-]+/site\.standard\.publication/[A-Za-z0-9._~-]+$"
)
DOC_TAG_RE = re.compile(
    r"""<link[^>]*rel=["']site\.standard\.document["'][^>]*>""", re.I
)
CANON_RE = re.compile(
    r"""<link[^>]*rel=["']canonical["'][^>]*href=["']([^"']+)["']""", re.I
)

# fields we report coverage on: (name, why it matters)
COVERAGE_FIELDS = [
    ("textContent", "the article body indexers embed and reader apps render"),
    ("description", "the snippet shown in Bluesky cards and search results"),
    ("tags", "topic feeds and tag search"),
    ("coverImage", "the thumbnail in feeds and link cards"),
    ("updatedAt", "lets consumers detect edits and re-index"),
    ("bskyPostRef", "turns Bluesky replies into your comment thread"),
    ("content", "rich-format body so readers can render natively"),
    ("contributors", "co-authors, editors, translators"),
    ("links", "declared relationships to external resources"),
]


# ── plumbing ────────────────────────────────────────────────────────────────
def fetch(url, as_json=False, method="GET"):
    req = urllib.request.Request(url, headers={"User-Agent": UA}, method=method)
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        raw = r.read()
        body = raw.decode("utf-8", "replace")
        return (json.loads(body) if as_json else body), r.status


def try_fetch(url, as_json=False):
    """Returns (body_or_None, status_or_error_string)."""
    try:
        return fetch(url, as_json)
    except urllib.error.HTTPError as e:
        return None, e.code
    except Exception as e:  # noqa: BLE001
        return None, f"ERR:{type(e).__name__}"


class Findings:
    def __init__(self, site):
        self.site = site
        self.items = []

    def add(self, severity, code, message, count=None, samples=None):
        self.items.append(
            {
                "severity": severity,
                "code": code,
                "message": message,
                "count": count,
                "samples": samples or [],
            }
        )

    error = lambda self, *a, **k: self.add("error", *a, **k)  # noqa: E731
    warn = lambda self, *a, **k: self.add("warn", *a, **k)  # noqa: E731
    info = lambda self, *a, **k: self.add("info", *a, **k)  # noqa: E731

    @property
    def errors(self):
        return [i for i in self.items if i["severity"] == "error"]

    @property
    def warns(self):
        return [i for i in self.items if i["severity"] == "warn"]


# ── audit ───────────────────────────────────────────────────────────────────
def audit(domain, check_links=False, sample=None, workers=8, quiet=False):
    f = Findings(domain)
    out = {
        "domain": domain,
        "auditedAt": datetime.now(timezone.utc).isoformat(),
        "ok": False,
        "publication": {},
        "documents": {"total": 0, "coverage": {}},
        "links": {},
        "findings": f.items,
    }

    def say(*a):
        if not quiet:
            print(*a)

    say(f"\n\033[1mstandard.site audit — {domain}\033[0m")

    # 1. .well-known -----------------------------------------------------
    body, status = try_fetch(f"https://{domain}/.well-known/site.standard.publication")
    if body is None:
        f.error("WELLKNOWN_UNREACHABLE",
                f".well-known/site.standard.publication returned {status}")
        return out
    pub_uri = body.strip()
    if not AT_URI_RE.match(pub_uri):
        f.error("WELLKNOWN_INVALID",
                f".well-known did not return a publication AT-URI (got {pub_uri[:80]!r})")
        return out
    say(f"  well-known  → {pub_uri}")
    out["publicationUri"] = pub_uri

    did = pub_uri.split("/")[2]
    pub_rkey = pub_uri.rsplit("/", 1)[-1]
    out["did"] = did

    # 2. identity --------------------------------------------------------
    plc, status = try_fetch(f"https://plc.directory/{did}", as_json=True)
    if plc is None:
        f.error("DID_UNRESOLVABLE", f"could not resolve {did} at plc.directory ({status})")
        return out
    pds = next(
        (s["serviceEndpoint"] for s in plc.get("service", []) if s.get("id") == "#atproto_pds"),
        None,
    )
    if not pds:
        f.error("NO_PDS", "DID document has no #atproto_pds service entry")
        return out
    out["pds"] = pds
    say(f"  pds         → {pds}")

    aka = [a.replace("at://", "") for a in plc.get("alsoKnownAs", [])]
    if domain not in aka:
        f.warn("HANDLE_MISMATCH",
               f"domain is not in alsoKnownAs ({', '.join(aka) or 'none'}) — "
               "handle and publication domain differ")

    # 3. publication record ---------------------------------------------
    rec, status = try_fetch(
        f"{pds}/xrpc/com.atproto.repo.getRecord"
        f"?repo={did}&collection=site.standard.publication&rkey={pub_rkey}",
        as_json=True,
    )
    if rec is None:
        f.error("PUB_RECORD_MISSING",
                f".well-known points at a publication record that does not exist ({status})")
        return out
    pub = rec.get("value", {})
    out["publication"] = {
        "name": pub.get("name"),
        "url": pub.get("url"),
        "hasIcon": bool(pub.get("icon")),
        "hasTheme": bool(pub.get("basicTheme")),
        "hasDescription": bool(pub.get("description")),
        "preferences": pub.get("preferences"),
    }

    if not pub.get("url"):
        f.error("PUB_NO_URL", "publication is missing required `url`")
    elif pub["url"].endswith("/"):
        f.warn("PUB_URL_TRAILING_SLASH",
               f"`url` has a trailing slash ({pub['url']}) — spec says avoid; consumers "
               "that don't trim will build broken document URLs")
    if not pub.get("name"):
        f.error("PUB_NO_NAME", "publication is missing required `name`")
    if not pub.get("description"):
        f.warn("PUB_NO_DESCRIPTION", "publication has no `description`")
    if not pub.get("icon"):
        f.warn("PUB_NO_ICON", "publication has no `icon` — renders unbranded in reader apps")
    if not pub.get("basicTheme"):
        f.warn("PUB_NO_THEME", "publication has no `basicTheme` — consumers use their own colours")
    prefs = pub.get("preferences")
    if prefs is None:
        f.warn("PUB_NO_PREFERENCES",
               "no `preferences` object — `showInDiscover` is unset, so appearing in "
               "discovery feeds is left to each consumer's default")
    elif prefs.get("showInDiscover") is None:
        f.warn("PUB_NO_SHOWINDISCOVER", "`preferences` present but `showInDiscover` is unset")
    elif prefs.get("showInDiscover") is False:
        f.warn("PUB_DISCOVER_OFF", "`showInDiscover` is false — you are opted out of discovery feeds")

    # 4. documents -------------------------------------------------------
    recs, cursor = [], None
    while True:
        url = (f"{pds}/xrpc/com.atproto.repo.listRecords"
               f"?repo={did}&collection=site.standard.document&limit=100")
        if cursor:
            url += f"&cursor={cursor}"
        page, status = try_fetch(url, as_json=True)
        if page is None:
            f.error("DOC_LIST_FAILED", f"listRecords failed ({status})")
            break
        recs.extend(page.get("records", []))
        cursor = page.get("cursor")
        if not cursor:
            break
    n = len(recs)
    out["documents"]["total"] = n
    say(f"  documents   → {n}")
    if n == 0:
        f.warn("NO_DOCUMENTS", "publication has no document records")
        out["ok"] = not f.errors
        return out

    def present(v):
        if v is None:
            return False
        if isinstance(v, (list, dict, str)):
            return len(v) > 0
        return True

    # required fields
    for field in ("site", "title", "publishedAt"):
        missing = [r for r in recs if not present(r["value"].get(field))]
        if missing:
            f.error(f"DOC_MISSING_{field.upper()}",
                    f"{len(missing)} document(s) missing required `{field}`",
                    count=len(missing),
                    samples=[r["value"].get("path", r["uri"]) for r in missing[:5]])

    # coverage
    for field, why in COVERAGE_FIELDS:
        c = sum(1 for r in recs if present(r["value"].get(field)))
        pct = round(100 * c / n)
        out["documents"]["coverage"][field] = {"count": c, "pct": pct}
        if c == 0:
            sev = f.error if field == "textContent" else f.warn
            sev(f"DOC_NO_{field.upper()}",
                f"`{field}` on 0/{n} documents — {why}", count=0)
        elif pct < 60:
            f.warn(f"DOC_LOW_{field.upper()}",
                   f"`{field}` on {c}/{n} ({pct}%) — {why}", count=c)

    # hygiene
    bad_slash = [r for r in recs if r["value"].get("path") and not r["value"]["path"].startswith("/")]
    if bad_slash:
        f.error("DOC_PATH_NO_LEADING_SLASH",
                f"{len(bad_slash)} document(s) have a `path` without a leading slash",
                count=len(bad_slash), samples=[r["value"]["path"] for r in bad_slash[:5]])

    spacey = [r for r in recs if r["value"].get("path") and re.search(r"\s", r["value"]["path"])]
    if spacey:
        f.error("DOC_PATH_WHITESPACE",
                f"{len(spacey)} document(s) have whitespace in `path` — almost certainly a slug typo",
                count=len(spacey), samples=[r["value"]["path"] for r in spacey[:5]])

    mismatched = [r for r in recs if r["value"].get("site") and r["value"]["site"] != pub_uri]
    if mismatched:
        f.warn("DOC_SITE_MISMATCH",
               f"{len(mismatched)} document(s) point at a `site` other than this publication",
               count=len(mismatched),
               samples=list({r["value"]["site"] for r in mismatched})[:3])

    empty_desc = [r for r in recs if r["value"].get("description") == ""]
    if empty_desc:
        f.warn("DOC_EMPTY_DESCRIPTION",
               f"{len(empty_desc)} document(s) set `description` to an empty string — omit the "
               "field instead so consumers can fall back",
               count=len(empty_desc),
               samples=[r["value"].get("path", "") for r in empty_desc[:5]])

    now = datetime.now(timezone.utc)
    future = []
    for r in recs:
        pa = r["value"].get("publishedAt")
        if not pa:
            continue
        try:
            if datetime.fromisoformat(pa.replace("Z", "+00:00")) > now:
                future.append(r)
        except ValueError:
            f.warn("DOC_BAD_DATE", f"unparseable publishedAt: {pa!r}", samples=[pa])
    if future:
        f.warn("DOC_FUTURE_DATED",
               f"{len(future)} document(s) are future-dated — recency-weighted rankers will "
               "float these above your real posts",
               count=len(future),
               samples=[f"{r['value']['publishedAt'][:10]}  {r['value'].get('path','')}"
                        for r in future[:6]])

    seen = {}
    for r in recs:
        p = r["value"].get("path")
        if p:
            seen[p] = seen.get(p, 0) + 1
    dupes = [p for p, c in seen.items() if c > 1]
    if dupes:
        f.warn("DOC_DUPLICATE_PATH",
               f"{len(dupes)} path(s) are used by more than one record",
               count=len(dupes), samples=dupes[:5])

    # 5. live link check --------------------------------------------------
    if check_links:
        base = (pub.get("url") or f"https://{domain}").rstrip("/")
        pool = recs
        if sample and sample < len(recs):
            step = max(1, len(recs) // sample)
            pool = recs[::step][:sample]
        say(f"  live check  → {len(pool)} of {n} pages")

        def check(r):
            path = r["value"].get("path")
            if not path:
                return None
            url = base + path
            rkey = r["uri"].rsplit("/", 1)[-1]
            html, status = try_fetch(url)
            if html is None:
                return {"url": url, "status": status, "tag": None, "soft404": False}
            m = DOC_TAG_RE.search(html)
            tag = "missing" if not m else (
                "match" if f"site.standard.document/{rkey}" in m.group(0) else "mismatch")
            canon = CANON_RE.search(html)
            soft = bool(canon and "404" in canon.group(1))
            return {"url": url, "status": 200, "tag": tag, "soft404": soft}

        with cf.ThreadPoolExecutor(max_workers=workers) as ex:
            results = [x for x in ex.map(check, pool) if x]

        dead = [r for r in results if r["status"] != 200]
        soft = [r for r in results if r["soft404"]]
        no_tag = [r for r in results if r["tag"] == "missing"]
        mis_tag = [r for r in results if r["tag"] == "mismatch"]
        out["links"] = {
            "checked": len(results), "dead": len(dead), "soft404": len(soft),
            "missingTag": len(no_tag), "mismatchedTag": len(mis_tag),
            "deadUrls": [f"{r['status']} {r['url']}" for r in dead],
        }
        if dead:
            f.error("LINK_DEAD",
                    f"{len(dead)} record(s) point at URLs that do not resolve",
                    count=len(dead), samples=[f"{r['status']}  {r['url']}" for r in dead[:10]])
        if soft:
            f.error("LINK_SOFT_404",
                    f"{len(soft)} page(s) canonicalise to a 404",
                    count=len(soft), samples=[r["url"] for r in soft[:5]])
        if no_tag:
            f.error("LINK_TAG_MISSING",
                    f'{len(no_tag)} page(s) lack <link rel="site.standard.document"> — '
                    "those documents cannot be verified",
                    count=len(no_tag), samples=[r["url"] for r in no_tag[:5]])
        if mis_tag:
            f.error("LINK_TAG_MISMATCH",
                    f"{len(mis_tag)} page(s) carry a link tag pointing at the wrong record",
                    count=len(mis_tag), samples=[r["url"] for r in mis_tag[:5]])

    out["ok"] = not f.errors
    return out


# ── console rendering ───────────────────────────────────────────────────────
C = {"error": "\033[31mERROR\033[0m", "warn": "\033[33mWARN \033[0m", "info": "\033[36mINFO \033[0m"}


def render(result):
    print()
    for item in result["findings"]:
        print(f"  {C[item['severity']]}  {item['message']}")
        for s in item["samples"][:6]:
            print(f"           {s}")
    e = sum(1 for i in result["findings"] if i["severity"] == "error")
    w = sum(1 for i in result["findings"] if i["severity"] == "warn")
    print(f"\n  \033[1m{result['domain']}\033[0m: {e} error(s), {w} warning(s), "
          f"{result['documents']['total']} documents")


def main():
    ap = argparse.ArgumentParser(description="Audit a standard.site publication (read-only).")
    ap.add_argument("domains", nargs="+")
    ap.add_argument("--check-links", action="store_true",
                    help="fetch pages and verify link tags + that paths resolve")
    ap.add_argument("--sample", type=int, default=None, help="cap pages fetched per site")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--json", metavar="PATH", help="write structured findings to a file")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()

    results = []
    for d in a.domains:
        d = d.strip().replace("https://", "").replace("http://", "").rstrip("/")
        r = audit(d, a.check_links, a.sample, a.workers, a.quiet)
        if not a.quiet:
            render(r)
        results.append(r)

    if a.json:
        with open(a.json, "w") as fh:
            json.dump(results if len(results) > 1 else results[0], fh, indent=2)
        if not a.quiet:
            print(f"\nWrote {a.json}")

    sys.exit(1 if any(not r["ok"] for r in results) else 0)


if __name__ == "__main__":
    main()
