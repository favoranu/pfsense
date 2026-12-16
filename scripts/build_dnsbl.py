#!/usr/bin/env python3
"""Build pfBlockerNG-ready DNSBL feeds from HaGeZi's DNS blocklists.

Usage:
    python3 scripts/build_dnsbl.py --out OUT_DIR [--previous PREV_DIR] [--repo OWNER/REPO] [--branch BRANCH]
    python3 scripts/build_dnsbl.py --docs-only --repo OWNER/REPO [--branch BRANCH]

What it does for every feed in config/feeds.json:
  1. Downloads the HaGeZi "wildcard/*-onlydomains.txt" list (one domain per line).
  2. Validates it: every line must be a domain, and the entry count must be close to
     the "Number of entries" that HaGeZi states in the file header. A truncated or
     broken download never replaces a good list.
  3. Removes anything listed in custom/allowlist.txt.
  4. Writes OUT_DIR/<id>.txt with an attribution header.

If a feed fails validation, the previous published copy (from --previous) is kept.
It also publishes custom/blocklist.txt as its own feed, a GPL-3.0 LICENSE and NOTICE
for the HaGeZi data, and PFBLOCKERNG_SOURCES.md / sources.csv with the URL and
Header/Label to paste into pfBlockerNG.

Standard library only, so it runs on a stock GitHub Actions runner.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import re
import shutil
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / "config" / "feeds.json"
ALLOWLIST = ROOT / "custom" / "allowlist.txt"
BLOCKLIST = ROOT / "custom" / "blocklist.txt"
SOURCES_DOC = ROOT / "PFBLOCKERNG_SOURCES.md"

LICENSE_URL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/LICENSE"
HAGEZI_HOME = "https://github.com/hagezi/dns-blocklists"

# Labels pfBlockerNG accepts: letters, numbers and underscores, no spaces.
HEADER_RE = re.compile(r"^[A-Za-z0-9_]{1,30}$")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$"
)
# Fraction of HaGeZi's stated entry count a download must reach to be accepted.
MIN_RATIO = 0.95
USER_AGENT = "pfblockerng-dnsbl-builder/1.0 (+GitHub Actions)"


def log(msg: str) -> None:
    print(msg, flush=True)


def fetch(url: str, attempts: int = 3) -> str:
    last: Exception | None = None
    for i in range(attempts):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=120) as resp:
                return resp.read().decode("utf-8")
        except (urllib.error.URLError, TimeoutError, UnicodeDecodeError) as exc:
            last = exc
            time.sleep(5 * (i + 1))
    raise RuntimeError(f"download failed after {attempts} attempts: {url}: {last}")


def read_list(path: Path) -> list[str]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if line:
            out.append(line)
    return out


def parse_hagezi(text: str) -> tuple[dict[str, str], list[str]]:
    """Return (header fields, domains). Raises ValueError on bad content."""
    meta: dict[str, str] = {}
    domains: list[str] = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            if ":" in line:
                key, _, val = line[1:].partition(":")
                meta.setdefault(key.strip().lower(), val.strip())
            continue
        d = line.lower()
        if not DOMAIN_RE.match(d):
            raise ValueError(f"line {n} is not a domain: {line[:80]!r}")
        domains.append(d)
    if not domains:
        raise ValueError("no domains in download")
    stated = meta.get("number of entries", "").replace(",", "")
    if stated.isdigit() and len(domains) < int(stated) * MIN_RATIO:
        raise ValueError(f"only {len(domains)} of {stated} stated entries (truncated?)")
    return meta, domains


def raw_url(repo: str, branch: str, filename: str) -> str:
    return f"https://raw.githubusercontent.com/{repo}/{branch}/{filename}"


def write_feed(path: Path, title: str, lines: list[str], extra: list[str]) -> None:
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    header = [
        f"# Title: {title}",
        *extra,
        f"# Built: {now}",
        f"# Entries: {len(lines)}",
        "# Format: one domain per line (pfBlockerNG DNSBL, Format: Auto)",
        "#",
    ]
    path.write_text("\n".join(header + lines) + "\n", encoding="utf-8")


def build(out: Path, previous: Path | None, cfg: dict) -> list[str]:
    out.mkdir(parents=True, exist_ok=True)
    allow = set(read_list(ALLOWLIST))
    failures: list[str] = []

    for feed in cfg["feeds"]:
        fid, src = feed["id"], feed["source"]
        url = cfg["base_url"] + src
        target = out / f"{fid}.txt"
        try:
            meta, domains = parse_hagezi(fetch(url))
        except Exception as exc:  # noqa: BLE001 - report and keep the old copy
            failures.append(f"{fid}: {exc}")
            prev = previous / target.name if previous else None
            if prev and prev.exists():
                shutil.copy2(prev, target)
                log(f"!! {fid}: {exc} -> kept previous copy")
            else:
                log(f"!! {fid}: {exc} -> no previous copy, feed skipped")
            continue
        kept = [d for d in domains if d not in allow]
        write_feed(
            target,
            f"{meta.get('title', fid)} (pfBlockerNG mirror)",
            kept,
            [
                f"# Source: {url}",
                f"# Upstream version: {meta.get('version', 'unknown')}",
                f"# Upstream last modified: {meta.get('last modified', 'unknown')}",
                f"# Homepage: {HAGEZI_HOME}",
                "# License: GPL-3.0 (see LICENSE in this branch). Data (c) HaGeZi.",
                f"# Removed by custom allowlist: {len(domains) - len(kept)}",
            ],
        )
        log(f"ok {fid}: {len(kept)} domains")

    custom = sorted({d for d in read_list(BLOCKLIST) if DOMAIN_RE.match(d)} - allow)
    write_feed(out / "custom_blocklist.txt", "Custom blocklist", custom,
               ["# Source: custom/blocklist.txt on the main branch"])
    log(f"ok custom_blocklist: {len(custom)} domains")

    try:
        (out / "LICENSE").write_text(fetch(LICENSE_URL), encoding="utf-8")
    except Exception as exc:  # noqa: BLE001
        if previous and (previous / "LICENSE").exists():
            shutil.copy2(previous / "LICENSE", out / "LICENSE")
        else:
            failures.append(f"LICENSE: {exc}")
    (out / "NOTICE.md").write_text(
        "# Notice\n\n"
        f"The `hagezi_*.txt` files in this branch are unmodified domain data from "
        f"[HaGeZi's DNS Blocklists]({HAGEZI_HOME}), except that entries in this "
        "repository's `custom/allowlist.txt` are removed and a header is added. "
        "They are redistributed under the GNU General Public License v3.0; the full "
        "text is in `LICENSE`. Full credit for the lists goes to HaGeZi and the "
        "upstream sources they credit.\n\n"
        "This branch is rebuilt automatically by GitHub Actions. Do not edit it by hand.\n",
        encoding="utf-8",
    )
    return failures


def write_docs(cfg: dict, repo: str, branch: str, out: Path | None) -> None:
    rows = [
        (f["group"], f["header"], raw_url(repo, branch, f"{f['id']}.txt"), f["description"])
        for f in cfg["feeds"]
    ]
    rows.append(("Custom", "Custom_Blocklist",
                 raw_url(repo, branch, "custom_blocklist.txt"),
                 "Your own domains from custom/blocklist.txt"))

    lines = [
        "# pfBlockerNG DNSBL source definitions",
        "",
        "<!-- Generated by scripts/build_dnsbl.py from config/feeds.json. Edit those, not this file. -->",
        "",
        "Paste these into **Firewall > pfBlockerNG > DNSBL > DNSBL Groups > (your group) > "
        "DNSBL Source Definitions**. For each row: Format `Auto`, State `ON`, "
        "Source = the URL, Header/Label = the label.",
        "",
        "The lists are rebuilt every 6 hours from HaGeZi. Pick **one** Core list and at most "
        "**one** Threat Intelligence list; the bigger lists already contain the smaller ones.",
        "",
    ]
    group = None
    for g, header, url, desc in rows:
        if g != group:
            if group is not None:
                lines.append("")
            lines += [f"## {g}", "", "| Header/Label | Source URL | What it blocks |", "|---|---|---|"]
            group = g
        lines.append(f"| `{header}` | `{url}` | {desc} |")
    lines += ["", "Lists by [HaGeZi](https://github.com/hagezi/dns-blocklists), GPL-3.0.", ""]
    text = "\n".join(lines)

    SOURCES_DOC.write_text(text, encoding="utf-8")
    if out:
        (out / "PFBLOCKERNG_SOURCES.md").write_text(text, encoding="utf-8")
        with (out / "sources.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["group", "header_label", "source_url", "description"])
            w.writerows(rows)


def check_config(cfg: dict) -> None:
    ids, headers = set(), set()
    for f in cfg["feeds"]:
        if not HEADER_RE.match(f["header"]):
            sys.exit(f"invalid pfBlockerNG Header/Label: {f['header']!r}")
        if not re.match(r"^[a-z0-9_]+$", f["id"]):
            sys.exit(f"invalid feed id: {f['id']!r}")
        if f["id"] in ids or f["header"] in headers:
            sys.exit(f"duplicate feed id or header: {f['id']} / {f['header']}")
        ids.add(f["id"])
        headers.add(f["header"])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, help="directory to write the built feeds to")
    ap.add_argument("--previous", type=Path, help="previously published feeds (fallback on failure)")
    ap.add_argument("--repo", default="favoranu/pfsense", help="OWNER/REPO used in the generated URLs")
    ap.add_argument("--branch", default="dnsbl", help="branch the feeds are published to")
    ap.add_argument("--docs-only", action="store_true", help="only regenerate PFBLOCKERNG_SOURCES.md")
    args = ap.parse_args()

    cfg = json.loads(CONFIG.read_text(encoding="utf-8"))
    check_config(cfg)

    if args.docs_only:
        write_docs(cfg, args.repo, args.branch, None)
        return 0
    if not args.out:
        ap.error("--out is required unless --docs-only")

    failures = build(args.out, args.previous, cfg)
    write_docs(cfg, args.repo, args.branch, args.out)
    if failures:
        for f in failures:
            # Shows up as a warning annotation on the GitHub Actions run.
            log(f"::warning title=Feed not updated::{f}")
    # Fail the run only when nothing at all could be built, so one flaky
    # upstream file never blocks the rest from updating.
    built = [p for p in args.out.glob("hagezi_*.txt")]
    return 1 if not built else 0


if __name__ == "__main__":
    sys.exit(main())
