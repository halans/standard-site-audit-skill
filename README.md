# standard-site-audit-skill

A Claude Code skill for auditing, reporting on, and fixing (Hugo) [standard.site](https://standard.site) (`site.standard`) long-form publishing records on AT Protocol.

Use it to check, validate, debug, or improve a standard.site implementation — including diagnosing why blog posts aren't appearing in atproto readers, search, or Bluesky link cards.

## Contents

- [`standard-site-audit/SKILL.md`](standard-site-audit/SKILL.md) — the skill definition
- `standard-site-audit/scripts/` — three stdlib-only Python scripts (no pip install required)
  - `audit.py` — read-only audit of a domain's standard.site records
  - `report.py` — turns audit findings into a Markdown or HTML report
  - `remediate.py` — applies guarded fixes (backfilling `textContent`, setting `showInDiscover`, uploading icons/themes, pruning dead records)
- `standard-site-audit/references/` — optional Hugo build-time integration (custom output format, head partial, and a Node reconciler script)

## Quick start

```bash
# 1. audit (read-only)
python3 standard-site-audit/scripts/audit.py example.com --check-links --json findings.json

# 2. report
python3 standard-site-audit/scripts/report.py findings.json -o report.md

# 3. fix (requires an app password, never an account password)
export STANDARD_APP_PASSWORD=xxxx-xxxx-xxxx-xxxx
python3 standard-site-audit/scripts/remediate.py example.com textcontent --dry-run
```

See [`standard-site-audit/SKILL.md`](standard-site-audit/SKILL.md) for full documentation of finding codes, remediation subcommands, and CI usage.

## Requirements

Python 3.8+, stdlib only. Outbound HTTPS access to the target domain, `plc.directory`, `public.api.bsky.app`, and the resolved PDS host. The `references/` reconciler additionally needs Node 18+.

## License

MIT
