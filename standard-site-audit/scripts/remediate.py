#!/usr/bin/env python3
"""
remediate.py — apply fixes to a site.standard publication.

This is the WRITE counterpart to audit.py. It authenticates with an app password
and modifies records in your PDS. Every command supports --dry-run, and every
record update merges into the existing record rather than replacing it, so
fields this script does not manage (coverImage blobs, bskyPostRef, contributors,
content, links, labels) always survive.

    export STANDARD_HANDLE=example.com          # optional; defaults to <domain>
    export STANDARD_APP_PASSWORD=xxxx-xxxx-xxxx-xxxx

    python3 remediate.py example.com textcontent --dry-run
    python3 remediate.py example.com textcontent --limit 20
    python3 remediate.py example.com discover --on
    python3 remediate.py example.com branding --icon icon.png --theme '#0b7285,#fff,#1a1c1f,#fff'
    python3 remediate.py example.com prune --dry-run
    python3 remediate.py example.com prune --yes

Use an app password (Settings → Privacy and security → App passwords), never
your account password.

Exit codes:  0 = success   1 = failure   2 = usage
"""

import argparse
import concurrent.futures as cf
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

UA = "standard-site-remediate/1.0 (+https://standard.site)"
TIMEOUT = 30
BATCH = 50           # applyWrites operations per request
PAUSE = 0.4          # seconds between batches, to stay polite with the rate limiter
MAX_RETRIES = 4

# Record size limits. atproto caps a record's DAG-CBOR encoding at 1 MiB
# (MAX_CBOR_RECORD_SIZE) and any single string at 1 MiB (MAX_RECORD_STRING_LEN).
# The official guidance is stricter than the cap: keep records to "a few dozen
# KBytes" and use a blob beyond that. Records are also broadcast to every relay
# on the firehose, so a fat record is a fat broadcast to the whole network.
HARD_RECORD_BYTES = 900_000     # refuse anything near the 1 MiB protocol cap
WARN_RECORD_BYTES = 120_000     # well past "a few dozen KB" — worth flagging
DEFAULT_MAX_BYTES = 100_000     # default textContent budget

DOC = "site.standard.document"
PUB = "site.standard.publication"


# ── http ────────────────────────────────────────────────────────────────────
def request(url, method="GET", body=None, headers=None, raw=False):
    h = {"User-Agent": UA}
    if headers:
        h.update(headers)
    data = None
    if body is not None:
        if isinstance(body, (bytes, bytearray)):
            data = body
        else:
            data = json.dumps(body).encode()
            h.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        payload = r.read()
        if raw:
            return payload, r.status
        text = payload.decode("utf-8", "replace")
        return (json.loads(text) if text else {}), r.status


def get_json(url):
    out, _ = request(url)
    return out


def try_get(url):
    """Returns (body_text, status). status is an int, or 'ERR:<Type>'."""
    try:
        raw, status = request(url, raw=True)
        return raw.decode("utf-8", "replace"), status
    except urllib.error.HTTPError as e:
        return None, e.code
    except Exception as e:  # noqa: BLE001
        return None, f"ERR:{type(e).__name__}"


# ── html → plaintext ────────────────────────────────────────────────────────
ENTITIES = {
    "amp": "&", "lt": "<", "gt": ">", "quot": '"', "apos": "'", "#39": "'",
    "nbsp": " ", "mdash": "—", "ndash": "–", "hellip": "…",
    "rsquo": "’", "lsquo": "‘", "ldquo": "“", "rdquo": "”",
}
BLOCK_CLOSE = re.compile(r"</(p|div|li|h[1-6]|blockquote|pre|tr|section)>", re.I)
DROP_TAGS = re.compile(
    r"<(script|style|noscript|svg|template|form)\b[^>]*>.*?</\1>", re.I | re.S)
DROP_CHROME = re.compile(r"<(nav|header|footer|aside)\b[^>]*>.*?</\1>", re.I | re.S)
ENT_RE = re.compile(r"&(#x?[0-9a-fA-F]+|[a-zA-Z]+);")


def _entity(m):
    e = m.group(1)
    if e.startswith("#"):
        try:
            cp = int(e[2:], 16) if e[1] in "xX" else int(e[1:])
            return chr(cp)
        except (ValueError, OverflowError):
            return m.group(0)
    return ENTITIES.get(e.lower(), m.group(0))


def html_to_text(html):
    region = None
    for pat in (r"<article\b[^>]*>(.*?)</article>",
                r"<main\b[^>]*>(.*?)</main>",
                r"<body\b[^>]*>(.*?)</body>"):
        m = re.search(pat, html, re.I | re.S)
        if m:
            region = m.group(1)
            break
    text = region if region is not None else html
    text = DROP_TAGS.sub(" ", text)
    text = DROP_CHROME.sub(" ", text)
    text = re.sub(r"<!--.*?-->", " ", text, flags=re.S)
    text = BLOCK_CLOSE.sub("\n", text)
    text = re.sub(r"<br\s*/?>", "\n", text, flags=re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    text = ENT_RE.sub(_entity, text)
    text = re.sub(r"[ \t ]+", " ", text)
    text = re.sub(r" ?\n ?", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


MD_PATTERNS = [
    (re.compile(r"^---\n.*?\n---\n", re.S), ""),
    (re.compile(r"```.*?```", re.S), " "),
    (re.compile(r"`([^`]*)`"), r"\1"),
    (re.compile(r"!\[[^\]]*\]\([^)]*\)"), " "),
    (re.compile(r"\[([^\]]*)\]\([^)]*\)"), r"\1"),
    (re.compile(r"^\s{0,3}#{1,6}\s+", re.M), ""),
    (re.compile(r"^\s{0,3}>\s?", re.M), ""),
    (re.compile(r"[*_]{1,3}([^*_]+)[*_]{1,3}"), r"\1"),
    (re.compile(r"^\s*[-*+]\s+", re.M), ""),
    (re.compile(r"\n{3,}"), "\n\n"),
]


def markdown_to_text(md):
    for pat, rep in MD_PATTERNS:
        md = pat.sub(rep, md)
    return md.strip()


MD_LINK_RE = re.compile(
    r"""<link[^>]*(?:type=["']text/markdown["'][^>]*href=["']([^"']+)|"""
    r"""href=["']([^"']+)["'][^>]*type=["']text/markdown["'])""", re.I)



def _fit_bytes(text, limit):
    """Trim text so its UTF-8 encoding fits in `limit` bytes, at a word boundary."""
    encoded = text.encode("utf-8")
    if len(encoded) <= limit:
        return text, False
    cut = encoded[:limit].decode("utf-8", "ignore")
    trimmed = cut.rsplit(" ", 1)[0] if " " in cut[-200:] else cut
    return trimmed, True


# ── session ─────────────────────────────────────────────────────────────────
class Session:
    def __init__(self, domain, handle=None, need_auth=True):
        self.domain = domain
        self.handle = handle or os.environ.get("STANDARD_HANDLE") or domain
        self.jwt = None

        body, status = try_get(f"https://{domain}/.well-known/{PUB}")
        if body is None:
            die(f".well-known/{PUB} returned {status} — nothing to remediate against")
        self.pub_uri = body.strip()
        self.did = self.pub_uri.split("/")[2]
        self.pub_rkey = self.pub_uri.rsplit("/", 1)[-1]

        plc = get_json(f"https://plc.directory/{self.did}")
        self.pds = next((s["serviceEndpoint"] for s in plc.get("service", [])
                         if s.get("id") == "#atproto_pds"), None)
        if not self.pds:
            die("DID document has no #atproto_pds entry")

        print(f"  domain      {domain}")
        print(f"  did         {self.did}")
        print(f"  pds         {self.pds}")

        if need_auth:
            pw = os.environ.get("STANDARD_APP_PASSWORD")
            if not pw:
                die("STANDARD_APP_PASSWORD is not set. Use an app password, not your "
                    "account password.")
            try:
                s, _ = request(f"{self.pds}/xrpc/com.atproto.server.createSession",
                               "POST", {"identifier": self.handle, "password": pw})
            except urllib.error.HTTPError as e:
                die(f"login failed ({e.code}) for handle {self.handle!r} — check "
                    "STANDARD_HANDLE and STANDARD_APP_PASSWORD")
            self.jwt = s["accessJwt"]
            if s.get("did") != self.did:
                die(f"logged in as {s.get('did')} but the publication belongs to "
                    f"{self.did} — wrong account")
            print(f"  auth        ok ({self.handle})")

    @property
    def auth(self):
        return {"Authorization": f"Bearer {self.jwt}"} if self.jwt else {}

    def publication(self):
        out = get_json(f"{self.pds}/xrpc/com.atproto.repo.getRecord"
                       f"?repo={self.did}&collection={PUB}&rkey={self.pub_rkey}")
        return out.get("value", {})

    def documents(self):
        recs, cursor = [], None
        while True:
            url = (f"{self.pds}/xrpc/com.atproto.repo.listRecords"
                   f"?repo={self.did}&collection={DOC}&limit=100")
            if cursor:
                url += f"&cursor={cursor}"
            page = get_json(url)
            recs.extend(page.get("records", []))
            cursor = page.get("cursor")
            if not cursor:
                return recs

    def apply_writes(self, writes, label="writes"):
        """Batched applyWrites with retry/backoff."""
        done = 0
        for i in range(0, len(writes), BATCH):
            chunk = writes[i:i + BATCH]
            for attempt in range(1, MAX_RETRIES + 1):
                try:
                    request(f"{self.pds}/xrpc/com.atproto.repo.applyWrites", "POST",
                            {"repo": self.did, "writes": chunk}, self.auth)
                    done += len(chunk)
                    print(f"    {done}/{len(writes)} {label}")
                    break
                except Exception as e:  # noqa: BLE001
                    if attempt == MAX_RETRIES:
                        die(f"applyWrites failed after {MAX_RETRIES} attempts: {e}")
                    wait = 2 * attempt
                    print(f"    retry {attempt} in {wait}s — {str(e)[:120]}")
                    time.sleep(wait)
            time.sleep(PAUSE)
        return done

    def put_publication(self, record):
        request(f"{self.pds}/xrpc/com.atproto.repo.putRecord", "POST",
                {"repo": self.did, "collection": PUB, "rkey": self.pub_rkey,
                 "record": {"$type": PUB, **record}}, self.auth)

    def upload_blob(self, data, mime):
        out, _ = request(f"{self.pds}/xrpc/com.atproto.repo.uploadBlob", "POST",
                         data, {**self.auth, "Content-Type": mime})
        return out["blob"]


def die(msg):
    print(f"\n  \033[31merror\033[0m  {msg}\n", file=sys.stderr)
    sys.exit(1)


# ── command: textcontent ────────────────────────────────────────────────────
def cmd_textcontent(a):
    s = Session(a.domain, a.handle, need_auth=not a.dry_run)
    pub = s.publication()
    base = (pub.get("url") or f"https://{a.domain}").rstrip("/")
    recs = s.documents()

    todo = [r for r in recs
            if r["value"].get("path") and (a.force or not r["value"].get("textContent"))]
    if a.limit:
        todo = todo[:a.limit]
    print(f"\n  {len(recs)} documents, {len(todo)} to process"
          f"{' (dry run)' if a.dry_run else ''}\n")
    if not todo:
        print("  Nothing to do.")
        return 0

    writes, skipped = [], []

    def work(rec):
        path = rec["value"]["path"]
        url = base + path
        rkey = rec["uri"].rsplit("/", 1)[-1]
        html, status = try_get(url)
        if html is None:
            skipped.append((str(status), url))
            return None

        text = None
        if a.prefer_md:
            m = MD_LINK_RE.search(html)
            href = (m.group(1) or m.group(2)) if m else None
            if href:
                md_url = href if href.startswith("http") else base + href if href.startswith("/") \
                    else url.rstrip("/") + "/" + href
                md, st = try_get(md_url)
                if md is not None:
                    text = markdown_to_text(md)
        if not text:
            text = html_to_text(html)

        if len(text) < a.min_chars:
            skipped.append((f"only {len(text)} chars", url))
            return None

        # The protocol caps records in BYTES, not characters (MAX_CBOR_RECORD_SIZE
        # and MAX_RECORD_STRING_LEN are both 1 MiB). Truncating on character count
        # under-counts any multi-byte text — CJK, accented Latin, emoji — so cap on
        # encoded length and cut at a word boundary.
        truncated = False
        if len(text) > a.max_chars:
            text = text[:a.max_chars].rsplit(" ", 1)[0]
            truncated = True
        text, did_trim = _fit_bytes(text, a.max_bytes)
        truncated = truncated or did_trim

        value = dict(rec["value"])
        value["textContent"] = text

        # Guard the whole-record cap, not just the field. A record that still
        # exceeds it after trimming is skipped rather than rejected by the PDS
        # mid-batch.
        size = len(json.dumps(value).encode())
        if size > HARD_RECORD_BYTES:
            skipped.append((f"record {size:,}B > cap", url))
            return None
        if size > WARN_RECORD_BYTES:
            print(f"    \033[33mlarge\033[0m {size:>9,}B  {rec['value']['path']}")
        if not a.no_updated_at and not value.get("updatedAt"):
            value["updatedAt"] = datetime.now(timezone.utc).isoformat(timespec="milliseconds") \
                                         .replace("+00:00", "Z")
        return {
            "$type": "com.atproto.repo.applyWrites#update",
            "collection": DOC, "rkey": rkey, "value": value,
        }, len(text), truncated, path

    with cf.ThreadPoolExecutor(max_workers=a.workers) as ex:
        for i, out in enumerate(ex.map(work, todo), 1):
            if not out:
                continue
            w, n, trunc, path = out
            writes.append(w)
            if a.dry_run or i % 25 == 0:
                print(f"    {n:>6} chars{' (truncated)' if trunc else ''}  {path}")

    print(f"\n  extracted {len(writes)}, skipped {len(skipped)}")
    for reason, url in skipped[:15]:
        print(f"    {reason:<22} {url}")

    if a.dry_run:
        print("\n  Dry run — nothing written.")
        return 0
    if not writes:
        return 0
    print(f"\n  Writing {len(writes)} records…")
    s.apply_writes(writes, "updated")
    print("\n  Done.")
    return 0


# ── command: discover ───────────────────────────────────────────────────────
def cmd_discover(a):
    s = Session(a.domain, a.handle, need_auth=not a.dry_run)
    pub = s.publication()
    want = not a.off
    current = (pub.get("preferences") or {}).get("showInDiscover")
    print(f"\n  showInDiscover: {current if current is not None else 'unset'} → {want}")
    if current == want:
        print("  Already set. Nothing to do.")
        return 0
    if a.dry_run:
        print("\n  Dry run — nothing written.")
        return 0
    record = dict(pub)
    record["preferences"] = {**(record.get("preferences") or {}), "showInDiscover": want}
    s.put_publication(record)
    print("  Written.")
    return 0


# ── command: branding ───────────────────────────────────────────────────────
MIME = {"png": "image/png", "webp": "image/webp", "jpg": "image/jpeg",
        "jpeg": "image/jpeg", "svg": "image/svg+xml", "gif": "image/gif"}


def hex_rgb(h):
    v = h.strip().lstrip("#")
    if len(v) == 3:
        v = "".join(c * 2 for c in v)
    if len(v) != 6:
        die(f"bad hex colour: {h!r}")
    return {"$type": "site.standard.theme.color#rgb",
            "r": int(v[0:2], 16), "g": int(v[2:4], 16), "b": int(v[4:6], 16)}


def cmd_branding(a):
    if not a.icon and not a.theme and not a.description:
        die("nothing to do — pass --icon, --theme and/or --description")
    s = Session(a.domain, a.handle, need_auth=not a.dry_run)
    pub = s.publication()
    record = dict(pub)
    changes = []

    if a.theme:
        parts = [p for p in a.theme.split(",") if p.strip()]
        if len(parts) != 4:
            die("--theme needs 4 comma-separated hex colours: "
                "accent,background,foreground,accentForeground")
        record["basicTheme"] = {
            "$type": "site.standard.theme.basic",
            "accent": hex_rgb(parts[0]), "background": hex_rgb(parts[1]),
            "foreground": hex_rgb(parts[2]), "accentForeground": hex_rgb(parts[3]),
        }
        changes.append(f"basicTheme = {a.theme}")

    if a.description:
        record["description"] = a.description
        changes.append(f"description = {a.description[:60]!r}")

    if record.get("url", "").endswith("/"):
        record["url"] = record["url"].rstrip("/")
        changes.append(f"url trailing slash trimmed → {record['url']}")

    icon_bytes = None
    if a.icon:
        with open(a.icon, "rb") as fh:
            icon_bytes = fh.read()
        if len(icon_bytes) > 1_000_000:
            die(f"icon is {len(icon_bytes):,} bytes; the limit is 1MB")
        ext = a.icon.rsplit(".", 1)[-1].lower()
        if ext not in MIME:
            die(f"unsupported icon type .{ext}")
        changes.append(f"icon = {a.icon} ({MIME[ext]}, {len(icon_bytes):,}B)")

    print("\n  Changes:")
    for c in changes:
        print(f"    {c}")
    if a.dry_run:
        print("\n  Dry run — nothing written.")
        return 0

    if icon_bytes:
        ext = a.icon.rsplit(".", 1)[-1].lower()
        record["icon"] = s.upload_blob(icon_bytes, MIME[ext])
    s.put_publication(record)
    print("\n  Written.")
    return 0


# ── command: prune ──────────────────────────────────────────────────────────
_BAD_PATH = re.compile(r"""[\s<>"{}|\\^`]""")


def cmd_prune(a):
    """Delete records whose paths definitively do not exist.

    'Gone' means one of two things:
      * HTTP 404 or 410 from the live site, confirmed across --passes probes, or
      * a path that is structurally un-fetchable (whitespace or other characters
        that cannot appear in a URL), which can never resolve for anyone.

    Everything else — timeouts, connection errors, 5xx — is inconclusive and is
    never deleted. A flaky network must not be able to destroy records.
    """
    s = Session(a.domain, a.handle, need_auth=not a.dry_run)
    pub = s.publication()
    base = (pub.get("url") or f"https://{a.domain}").rstrip("/")
    recs = s.documents()
    withpath = [r for r in recs if r["value"].get("path")]
    print(f"\n  checking {len(withpath)} document paths "
          f"({a.passes} pass{'es' if a.passes > 1 else ''} before deleting)\n")

    def probe(rec):
        path = rec["value"]["path"]
        url = base + path
        if _BAD_PATH.search(path):
            # cannot be requested at all — no probe needed, and no amount of
            # retrying will change the answer
            return rec, "MALFORMED", url
        _, status = try_get(url)
        return rec, status, url

    # structurally broken paths are gone by definition; they skip the probe loop
    malformed = [(r, "MALFORMED", base + r["value"]["path"])
                 for r in withpath if _BAD_PATH.search(r["value"]["path"])]
    probeable = [r for r in withpath if not _BAD_PATH.search(r["value"]["path"])]

    gone, inconclusive = [], []
    candidates = probeable
    for p in range(a.passes):
        still = []
        round_inconclusive = []
        with cf.ThreadPoolExecutor(max_workers=a.workers) as ex:
            for rec, status, url in ex.map(probe, candidates):
                if status in (404, 410):
                    still.append((rec, status, url))
                elif isinstance(status, str) or (isinstance(status, int) and status >= 500):
                    round_inconclusive.append((rec, status, url))
        inconclusive = round_inconclusive
        candidates = [r for r, _, _ in still]
        gone = still
        if p < a.passes - 1 and candidates:
            time.sleep(2)

    gone = malformed + gone

    # a record only counts as gone if it failed on the final pass
    for rec, status, url in gone:
        print(f"    \033[31m{status}\033[0m  {url}")
    if inconclusive:
        print(f"\n  {len(inconclusive)} path(s) inconclusive (timeout/5xx) — not touching:")
        for rec, status, url in inconclusive[:10]:
            print(f"    {status}  {url}")

    if not gone:
        print("\n  Nothing to prune.")
        return 0

    # A future-dated record pointing at a 404 is usually a scheduling bug, not a
    # dead post — the page will exist once that date arrives. Deleting it throws
    # away work; fixing the date does not.
    now = datetime.now(timezone.utc)

    def is_future(rec):
        pa = rec["value"].get("publishedAt")
        if not pa:
            return False
        try:
            return datetime.fromisoformat(pa.replace("Z", "+00:00")) > now
        except ValueError:
            return False

    scheduled = [g for g in gone if is_future(g[0])]
    if scheduled:
        print(f"\n  \033[33mheads up\033[0m  {len(scheduled)} of these are future-dated. That "
              "usually means the\n            publish date is wrong, not that the post is dead. "
              "Deleting\n            discards the record; correcting the date keeps it.")
        for rec, _, url in scheduled[:8]:
            print(f"              {rec['value']['publishedAt'][:10]}  {url}")
        if not a.include_scheduled:
            gone = [g for g in gone if not is_future(g[0])]
            print("\n            Skipping them. Pass --include-scheduled to delete anyway.")

    if not gone:
        print("\n  Nothing left to prune.")
        return 0

    print(f"\n  {len(gone)} record(s) would be deleted.")
    if a.dry_run:
        print("  Dry run — nothing written.")
        return 0
    if not a.yes:
        die("prune is destructive. Re-run with --yes to confirm, or --dry-run to preview.")

    writes = [{"$type": "com.atproto.repo.applyWrites#delete",
               "collection": DOC, "rkey": rec["uri"].rsplit("/", 1)[-1]}
              for rec, _, _ in gone]
    s.apply_writes(writes, "deleted")
    print("\n  Done.")
    return 0


# ── cli ─────────────────────────────────────────────────────────────────────
def main():
    ap = argparse.ArgumentParser(
        description="Apply fixes to a site.standard publication (writes to your PDS).")
    ap.add_argument("domain")
    sub = ap.add_subparsers(dest="command", required=True)

    # shared flags, attached to every subcommand so they can follow it on the
    # command line: `remediate.py example.com textcontent --dry-run`
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--handle", help="login handle if it differs from the domain")
    common.add_argument("--dry-run", action="store_true",
                        help="show what would change, write nothing")
    common.add_argument("--workers", type=int, default=6)

    t = sub.add_parser("textcontent", parents=[common],
                       help="backfill textContent from published pages")
    t.add_argument("--limit", type=int)
    t.add_argument("--force", action="store_true", help="rewrite records that already have it")
    t.add_argument("--prefer-md", action="store_true",
                   help="use the text/markdown alternate when the page advertises one")
    t.add_argument("--max-chars", type=int, default=60000,
                   help="character ceiling applied before the byte budget")
    t.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES,
                   help=f"UTF-8 byte budget for textContent — authoritative, since the "
                        f"protocol caps bytes not characters (default {DEFAULT_MAX_BYTES:,})")
    t.add_argument("--min-chars", type=int, default=120,
                   help="skip pages that extract to less than this")
    t.add_argument("--no-updated-at", action="store_true")
    t.set_defaults(fn=cmd_textcontent)

    d = sub.add_parser("discover", parents=[common], help="set preferences.showInDiscover")
    d.add_argument("--on", action="store_true", default=True)
    d.add_argument("--off", action="store_true")
    d.set_defaults(fn=cmd_discover)

    b = sub.add_parser("branding", parents=[common], help="upload icon, set basicTheme and description")
    b.add_argument("--icon", metavar="PATH", help="square image, >=256x256, under 1MB")
    b.add_argument("--theme", metavar="HEX", help="accent,background,foreground,accentForeground")
    b.add_argument("--description")
    b.set_defaults(fn=cmd_branding)

    p = sub.add_parser("prune", parents=[common], help="delete records whose paths return 404")
    p.add_argument("--yes", action="store_true", help="required to actually delete")
    p.add_argument("--include-scheduled", action="store_true",
                   help="also delete future-dated records (default: skip them)")
    p.add_argument("--passes", type=int, default=2,
                   help="confirm the 404 this many times before deleting (default 2)")
    p.set_defaults(fn=cmd_prune)

    a = ap.parse_args()
    a.domain = a.domain.replace("https://", "").replace("http://", "").rstrip("/")
    print(f"\n\033[1mstandard.site remediate — {a.domain} · {a.command}\033[0m")
    sys.exit(a.fn(a) or 0)


if __name__ == "__main__":
    main()
