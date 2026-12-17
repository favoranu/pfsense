#!/usr/bin/env python3
"""Favoranu Shield: build pfBlockerNG DNSBL lists from many open sources.

Usage:
    python3 scripts/build_dnsbl.py --out OUT_DIR [--previous PREV_DIR] [--repo OWNER/REPO] [--branch BRANCH]
    python3 scripts/build_dnsbl.py --docs-only [--repo OWNER/REPO] [--branch BRANCH]

Pipeline (see README.md for the reasoning):
  1. Download every source in config/sources.json and parse it (hosts, plain
     domains or Adblock "||domain^" rules) into normalized domains.
  2. Sanity-check each source. A failed download, or one that shrank by more
     than half since the last run, falls back to the cached copy from the last
     good run, so one broken upstream can't empty a list.
  3. Score every domain per category: the sum of the weights of the sources
     that list it. Tiers (lite / standard / strict) take each category at a
     minimum score, so the smaller tiers only carry domains that a curated
     source or several independent sources agree on.
  4. Remove public suffixes (Public Suffix List), protected domains
     (config/protected.txt) and the allowlist (custom/allowlist.txt), and add
     custom/blocklist.txt.
  5. Drop subdomains already covered by a listed parent, because pfBlockerNG's
     wildcard blocking covers them anyway. Smaller lists, same coverage.
  6. Refuse to publish a list that shrank by more than 30% since the last run
     (the previous copy stays up), then write the lists, stats, a changelog,
     attribution and the pfBlockerNG source definitions.

Standard library only, so it runs on a stock GitHub Actions runner.
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import gzip
import json
import os
import re
import shutil
import sys
import time
import zlib
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / "config" / "sources.json"
PROTECTED = ROOT / "config" / "protected.txt"
ALLOWLIST = ROOT / "custom" / "allowlist.txt"
BLOCKLIST = ROOT / "custom" / "blocklist.txt"
LICENSES_DIR = ROOT / "licenses"
SOURCES_DOC = ROOT / "PFBLOCKERNG_SOURCES.md"

PROJECT = "Favoranu Shield"
LIST_LICENSE = "CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/)"

HEADER_RE = re.compile(r"^[A-Za-z0-9_]{1,30}$")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+"
    r"(?=[a-z0-9-]*[a-z])[a-z0-9-]{2,63}$"
)
ADBLOCK_RE = re.compile(r"^\|\|([^\^/*$|]+)\^(?:\$(.*))?$")
# Adblock rule options that still mean "block this whole host".
ADBLOCK_OK_OPTIONS = {"third-party", "3p", "all", "document", "doc", "popup", "important"}
HOSTS_IPS = {"0.0.0.0", "127.0.0.1", "::", "::1", "0", "255.255.255.255"}
HOSTS_SKIP = {"localhost", "localhost.localdomain", "local", "broadcasthost",
              "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
              "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "0.0.0.0"}

SOURCE_MIN_RATIO = 0.5   # a source smaller than this x its last good size is treated as broken
OUTPUT_MIN_RATIO = 0.7   # a list smaller than this x its last published size is not published
MAX_FILE_BYTES = 95 * 1024 * 1024  # GitHub refuses files over 100 MB
CHANGELOG_KEEP = 120     # about a month of 6-hourly runs

_warnings: list[str] = []


def log(msg: str) -> None:
    print(msg, flush=True)


def warn(msg: str) -> None:
    _warnings.append(msg)
    # Shows up as a warning annotation on the GitHub Actions run.
    print(f"::warning::{msg}", flush=True)


# --------------------------------------------------------------------------- parsing

def normalize(raw: str) -> str | None:
    d = raw.strip().lower().rstrip(".")
    while d.startswith("*.") or d.startswith("."):
        d = d[2:] if d.startswith("*.") else d[1:]
    if not d:
        return None
    if not d.isascii():
        try:
            d = d.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    return d if DOMAIN_RE.match(d) else None


def parse(text: str, fmt: str) -> set[str]:
    out: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#!;[":
            continue
        if fmt == "adblock":
            m = ADBLOCK_RE.match(line)
            if not m:
                continue
            opts = {o.strip() for o in (m.group(2) or "").split(",") if o.strip()}
            if opts - ADBLOCK_OK_OPTIONS:
                continue
            cands = [m.group(1)]
        else:
            tokens = line.split("#", 1)[0].split()
            if not tokens:
                continue
            if tokens[0] in HOSTS_IPS:
                cands = tokens[1:]
            elif fmt == "domains":
                cands = tokens[:1]
            else:  # hosts line with another IP: not a block entry
                continue
        for c in cands:
            if c in HOSTS_SKIP:
                continue
            d = normalize(c)
            if d:
                out.add(d)
    return out


def read_list(path: Path) -> list[str]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if line:
            out.append(line)
    return out


class PublicSuffixes:
    def __init__(self, text: str):
        self.exact: set[str] = set()
        self.wild: set[str] = set()
        self.exceptions: set[str] = set()
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("//"):
                continue
            rule = line.split()[0].lower()
            if not rule.isascii():
                try:
                    rule = ".".join(p if p == "*" else p.encode("idna").decode() for p in rule.split("."))
                except UnicodeError:
                    continue
            if rule.startswith("!"):
                self.exceptions.add(rule[1:])
            elif rule.startswith("*."):
                self.wild.add(rule[2:])
            else:
                self.exact.add(rule)

    def is_suffix(self, d: str) -> bool:
        if d in self.exceptions:
            return False
        if d in self.exact:
            return True
        parent = d.partition(".")[2]
        return bool(parent) and parent in self.wild


# --------------------------------------------------------------------------- io helpers

def fetch(url: str, ua: str, attempts: int = 3) -> str:
    last: Exception | None = None
    for i in range(attempts):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": ua})
            with urllib.request.urlopen(req, timeout=180) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            last = exc
            time.sleep(5 * (i + 1))
    raise RuntimeError(f"{url}: {last}")


def read_gz_set(path: Path) -> set[str]:
    if not path.exists():
        return set()
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        return {l.strip() for l in fh if l.strip()}


def write_gz_set(path: Path, items: set[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt", encoding="utf-8", compresslevel=9) as fh:
        fh.write("\n".join(sorted(items)) + "\n")


def read_published(path: Path) -> set[str]:
    if not path.exists():
        return set()
    return {l.strip() for l in path.read_text(encoding="utf-8").splitlines()
            if l.strip() and not l.startswith("#")}


def raw_url(repo: str, branch: str, filename: str) -> str:
    return f"https://raw.githubusercontent.com/{repo}/{branch}/{filename}"


# --------------------------------------------------------------------------- build steps

def compress(domains: set[str]) -> list[str]:
    """Drop domains whose parent is also listed (wildcard blocking covers them)."""
    keep = []
    for d in domains:
        parts = d.split(".")
        if not any(".".join(parts[i:]) in domains for i in range(1, len(parts) - 1)):
            keep.append(d)
    keep.sort()
    return keep


def load_sources(cfg: dict, previous: Path | None, cache_out: Path,
                 prev_stats: dict) -> tuple[dict[str, set[str]], dict[str, dict]]:
    ua = cfg["user_agent"]
    data: dict[str, set[str]] = {}
    status: dict[str, dict] = {}
    prev_counts = {s["id"]: s.get("entries", 0) for s in prev_stats.get("sources", [])}
    for src in cfg["sources"]:
        sid = src["id"]
        cached = read_gz_set(previous / "cache" / f"{sid}.txt.gz") if previous else set()
        try:
            domains: set[str] = set()
            for url in src["urls"]:
                domains |= parse(fetch(url, ua), src["format"])
            if not domains:
                raise RuntimeError("no domains parsed")
            before = prev_counts.get(sid, 0)
            if before and len(domains) < before * SOURCE_MIN_RATIO:
                raise RuntimeError(f"shrank from {before} to {len(domains)} entries")
            state = "ok"
        except Exception as exc:  # noqa: BLE001 - fall back, report, carry on
            if cached:
                domains, state = cached, "cached"
                warn(f"source {sid}: {exc}; using the copy from the last good run")
            else:
                domains, state = set(), "failed"
                warn(f"source {sid}: {exc}; no cached copy, skipped this run")
        data[sid] = domains
        status[sid] = {"state": state}
        if domains:
            write_gz_set(cache_out / f"{sid}.txt.gz", domains)
        log(f"{state:6} {sid}: {len(domains)}")
    return data, status


def build(out: Path, previous: Path | None, cfg: dict, repo: str, branch: str) -> bool:
    out.mkdir(parents=True, exist_ok=True)
    prev_stats = {}
    if previous and (previous / "stats.json").exists():
        prev_stats = json.loads((previous / "stats.json").read_text(encoding="utf-8"))

    # Public Suffix List (cached like a source)
    psl_cache = out / "cache" / "public_suffix_list.dat"
    psl_cache.parent.mkdir(parents=True, exist_ok=True)
    try:
        psl_text = fetch(cfg["public_suffix_list"], cfg["user_agent"])
    except Exception as exc:  # noqa: BLE001
        prev_psl = previous / "cache" / "public_suffix_list.dat" if previous else None
        if not (prev_psl and prev_psl.exists()):
            sys.exit(f"Public Suffix List unavailable and no cached copy: {exc}")
        warn(f"Public Suffix List: {exc}; using cached copy")
        psl_text = prev_psl.read_text(encoding="utf-8")
    psl_cache.write_text(psl_text, encoding="utf-8")
    psl = PublicSuffixes(psl_text)

    data, src_status = load_sources(cfg, previous, out / "cache", prev_stats)

    # Score domains per category, and count how many sources list each one.
    scores: dict[str, collections.Counter] = {c: collections.Counter() for c in cfg["categories"]}
    seen: dict[str, collections.Counter] = {c: collections.Counter() for c in cfg["categories"]}
    for src in cfg["sources"]:
        cat = src["category"]
        for d in data[src["id"]]:
            scores[cat][d] += src["weight"]
            seen[cat][d] += 1
    for src in cfg["sources"]:
        doms = data[src["id"]]
        src_status[src["id"]].update(
            entries=len(doms),
            unique=sum(1 for d in doms if seen[src["category"]][d] == 1),
        )

    protected = set(read_list(PROTECTED))
    allow = read_list(ALLOWLIST)
    allow_exact = {a for a in allow if not a.startswith("*.")}
    allow_wild = {a[2:] for a in allow if a.startswith("*.")}
    custom = {d for d in (normalize(x) for x in read_list(BLOCKLIST)) if d}

    removed = collections.Counter()

    def allowed(d: str) -> str | None:
        if psl.is_suffix(d):
            return "public_suffix"
        if d in protected:
            return "protected"
        if d in allow_exact:
            return "allowlist"
        if allow_wild:
            parts = d.split(".")
            if any(".".join(parts[i:]) in allow_wild for i in range(len(parts) - 1)):
                return "allowlist"
        return None

    def finish(domains: set[str], track: bool = False) -> list[str]:
        kept = set()
        for d in domains:
            why = allowed(d)
            if why:
                if track:
                    removed[why] += 1
            else:
                kept.add(d)
        return compress(kept)

    outputs: dict[str, dict] = {}
    for tier, t in cfg["tiers"].items():
        doms = {d for cat, need in t["rules"].items() for d, s in scores[cat].items() if s >= need}
        outputs[tier] = {"header": t["header"], "description": t["description"],
                         "kind": "tier", "domains": finish(doms | custom, track=(tier == "strict"))}
    for cat, c in cfg["categories"].items():
        doms = finish(set(scores[cat]))
        n = c.get("parts", 1)
        if n == 1:
            outputs[cat] = {"header": c["header"], "description": c["description"],
                            "kind": "category", "domains": doms}
            continue
        # Too big for one GitHub file: split by a stable hash so a domain
        # always lands in the same part.
        buckets: list[list[str]] = [[] for _ in range(n)]
        for d in doms:
            buckets[zlib.crc32(d.encode()) % n].append(d)
        for i, part in enumerate(buckets, 1):
            outputs[f"{cat}_{i}"] = {"header": f"{c['header']}_{i}", "kind": "category",
                                     "description": f"{c['description']} (part {i} of {n}, add all parts)",
                                     "domains": part}
    outputs["custom"] = {"header": "Shield_Custom", "description": "Your own domains from custom/blocklist.txt",
                         "kind": "custom", "domains": finish(custom)}

    # Write lists, with the shrink guard and file-size guard.
    now = dt.datetime.now(dt.timezone.utc)
    stamp = now.strftime("%Y-%m-%d %H:%M UTC")
    prev_lists = {l["id"]: l.get("entries", 0) for l in prev_stats.get("lists", [])}
    changes, list_stats, changed = {}, [], False
    for lid, o in outputs.items():
        target = out / f"{lid}.txt"
        prev_file = previous / f"{lid}.txt" if previous else None
        doms = o["domains"]
        before = prev_lists.get(lid, 0)
        body = "\n".join([
            f"# Title: {PROJECT} - {o['header']}",
            f"# Description: {o['description']}",
            f"# Homepage: https://github.com/{repo}",
            f"# License: {LIST_LICENSE}. Sources and their licenses: NOTICE.md",
            f"# Updated: {stamp}",
            f"# Entries: {len(doms)}",
            "# Format: one domain per line. Use pfBlockerNG DNSBL with Wildcard Blocking (TLD).",
            "#",
            *doms,
        ]) + "\n"
        reason = None
        if lid != "custom" and before and len(doms) < before * OUTPUT_MIN_RATIO:
            reason = f"shrank from {before} to {len(doms)} entries"
        elif len(body.encode()) > MAX_FILE_BYTES:
            reason = f"{len(body.encode()) // 1048576} MB is over GitHub's file size limit"
        if reason:
            if prev_file and prev_file.exists():
                shutil.copy2(prev_file, target)
                warn(f"list {lid}: {reason}; kept the previous version")
            else:
                warn(f"list {lid}: {reason}; not published")
            entries = len(read_published(target)) if target.exists() else 0
            list_stats.append({"id": lid, "header": o["header"], "kind": o["kind"],
                               "entries": entries, "held_back": reason})
            continue
        old = read_published(prev_file) if prev_file else set()
        new = set(doms)
        added, dropped = len(new - old), len(old - new)
        if added or dropped or not old:
            changed = True
        changes[lid] = {"added": added, "removed": dropped}
        target.write_text(body, encoding="utf-8")
        list_stats.append({"id": lid, "header": o["header"], "kind": o["kind"],
                           "entries": len(doms), "added": added, "removed": dropped})
        log(f"list {lid}: {len(doms)} (+{added} / -{dropped})")

    stats = {
        "project": PROJECT,
        "updated": now.isoformat(timespec="seconds"),
        "lists": list_stats,
        "sources": [{"id": s["id"], "category": s["category"], "weight": s["weight"],
                     "license": s["license"], **src_status[s["id"]]} for s in cfg["sources"]],
        "removed_by_safety_filters": dict(removed),
        "warnings": _warnings,
    }
    (out / "stats.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
    write_stats_md(out, stats, stamp)
    write_changelog(out, previous, stamp, changes, changed)
    write_notice(out, cfg)
    write_docs(cfg, repo, branch, out)
    write_branch_readme(
        out, f"{PROJECT}: DNSBL lists for pfBlockerNG",
        [f"Free, open DNS blocklists built by {PROJECT} from openly licensed sources, with consensus "
         "scoring, tiers and categories. Pick one tier (Lite, Standard or Strict) and add category lists "
         "on top if you want them."],
        ["1. **Firewall > pfBlockerNG > DNSBL**: enable DNSBL, mode **Python**, and turn on "
         "**Wildcard Blocking (TLD)**.",
         "2. **DNSBL Groups > Add**, Action `Unbound`.",
         "3. Add source rows from the table above: Format `Auto`, State `ON`, Source = the URL, "
         "Header/Label = the label.",
         "4. Update every 4 or 8 hours, save, then **Update > Force Reload: DNSBL**."],
        stats, repo, branch, "PFBLOCKERNG_SOURCES.md", stamp)
    if previous and not (previous / "README.md").exists():
        changed = True  # publish the branch README even if no list changed
    return changed


# --------------------------------------------------------------------------- reports

def write_stats_md(out: Path, stats: dict, stamp: str) -> None:
    lines = [f"# {PROJECT} stats", "", f"Updated {stamp}.", "",
             "## Lists", "", "| List | Header/Label | Entries | Change this run |", "|---|---|---:|---|"]
    for l in stats["lists"]:
        ch = f"held back: {l['held_back']}" if "held_back" in l else f"+{l['added']:,} / -{l['removed']:,}"
        lines.append(f"| `{l['id']}.txt` | `{l['header']}` | {l['entries']:,} | {ch} |")
    lines += ["", "## Sources", "",
              "Unique = domains in this source that no other source in the same category lists.", "",
              "| Source | Category | Weight | License | Status | Entries | Unique |", "|---|---|---:|---|---|---:|---:|"]
    for s in stats["sources"]:
        lines.append(f"| {s['id']} | {s['category']} | {s['weight']} | {s['license']} | {s['state']} | "
                     f"{s.get('entries', 0):,} | {s.get('unique', 0):,} |")
    r = stats["removed_by_safety_filters"]
    lines += ["", "## Safety filters (strict tier)", "",
              f"- Public suffixes dropped: {r.get('public_suffix', 0):,}",
              f"- Protected domains dropped: {r.get('protected', 0):,}",
              f"- Allowlisted: {r.get('allowlist', 0):,}", ""]
    if stats["warnings"]:
        lines += ["## Warnings this run", "", *[f"- {w}" for w in stats["warnings"]], ""]
    (out / "STATS.md").write_text("\n".join(lines), encoding="utf-8")


def write_changelog(out: Path, previous: Path | None, stamp: str, changes: dict, changed: bool) -> None:
    history = []
    if previous and (previous / "changelog.json").exists():
        history = json.loads((previous / "changelog.json").read_text(encoding="utf-8"))
    if changed:
        history.insert(0, {"date": stamp, "changes": changes})
    history = history[:CHANGELOG_KEEP]
    (out / "changelog.json").write_text(json.dumps(history, indent=1) + "\n", encoding="utf-8")
    lines = [f"# {PROJECT} changelog", "", "Domains added / removed per list on each update (newest first).", ""]
    for h in history:
        parts = [f"{k} +{v['added']:,}/-{v['removed']:,}" for k, v in h["changes"].items()
                 if v["added"] or v["removed"]]
        lines.append(f"- **{h['date']}**: " + (", ".join(parts) if parts else "no changes"))
    (out / "CHANGELOG.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_branch_readme(out: Path, title: str, intro: list[str], setup: list[str], stats: dict,
                        repo: str, branch: str, sources_doc: str, stamp: str) -> None:
    """README.md for the published branch, so the branch explains itself on GitHub."""
    lines = [f"# {title}", "", *intro, "",
             f"Updated {stamp}. Rebuilt automatically every 6 hours; do not edit this branch by hand.", "",
             f"**Copy-paste source definitions: [{sources_doc}]({sources_doc})**", "",
             "## Lists", "", "| Header/Label | Entries | Source URL |", "|---|---:|---|"]
    for l in stats["lists"]:
        lines.append(f"| `{l['header']}` | {l['entries']:,} | `{raw_url(repo, branch, l['id'] + '.txt')}` |")
    lines += ["", "## Set it up in pfBlockerNG", "", *setup, "",
              "## More", "",
              "- [STATS.md](STATS.md): list sizes, per-source health and safety filter counts",
              "- [CHANGELOG.md](CHANGELOG.md): what was added and removed on each update",
              "- [NOTICE.md](NOTICE.md): sources, their licenses and attribution",
              f"- How it's built, allowlists and the full documentation: https://github.com/{repo}#readme", "",
              f"The lists are licensed under {LIST_LICENSE}.", ""]
    (out / "README.md").write_text("\n".join(lines), encoding="utf-8")


def write_notice(out: Path, cfg: dict) -> None:
    lines = [
        f"# {PROJECT}: notice and attribution", "",
        f"The lists in this branch are a compilation built by {PROJECT}'s own scoring, filtering and "
        f"tiering pipeline from the open sources below. The compiled lists are licensed under {LIST_LICENSE}, "
        "which is compatible with every source's license. Each source keeps its own license and copyright; "
        "full credit for the underlying data goes to them.", "",
        "| Source | Category | License | Homepage |", "|---|---|---|---|",
    ]
    for s in cfg["sources"]:
        lines.append(f"| {s['id']} | {s['category']} | {s['license']} | {s['homepage']} |")
    lines += ["", "Public Suffix List (MPL-2.0, https://publicsuffix.org/) is used only to filter entries "
              "and is not redistributed as a list.", "",
              "MIT-licensed sources require their copyright and permission notice to accompany copies; those "
              "notices are in `licenses/`.", "",
              "This branch is rebuilt automatically by GitHub Actions. Do not edit it by hand.", ""]
    (out / "NOTICE.md").write_text("\n".join(lines), encoding="utf-8")
    if LICENSES_DIR.exists():
        shutil.copytree(LICENSES_DIR, out / "licenses", dirs_exist_ok=True)


def category_rows(cid: str, c: dict) -> list[tuple[str, str, str]]:
    n = c.get("parts", 1)
    if n == 1:
        return [(c["header"], f"{cid}.txt", c["description"])]
    return [(f"{c['header']}_{i}", f"{cid}_{i}.txt", f"{c['description']} (part {i} of {n}, add all parts)")
            for i in range(1, n + 1)]


def write_docs(cfg: dict, repo: str, branch: str, out: Path | None) -> None:
    sections = [
        ("Tiers (pick ONE)", [(t["header"], f"{tid}.txt", t["description"]) for tid, t in cfg["tiers"].items()]),
        ("Category lists (optional add-ons)",
         [row for cid, c in cfg["categories"].items() for row in category_rows(cid, c)]),
        ("Your own list", [("Shield_Custom", "custom.txt", "Your own domains from custom/blocklist.txt")]),
    ]
    lines = [
        f"# {PROJECT}: pfBlockerNG DNSBL source definitions", "",
        "<!-- Generated by scripts/build_dnsbl.py from config/sources.json. Edit that, not this file. -->", "",
        "Add these under **Firewall > pfBlockerNG > DNSBL > DNSBL Groups > (your group) > "
        "DNSBL Source Definitions**. For each row: Format `Auto`, State `ON`, Source = the URL, "
        "Header/Label = the label.", "",
        "Pick **one** tier. The tiers already include the ads, tracking, telemetry and threat categories, so "
        "only add category lists that a tier leaves out (bypass, DynDNS, shorteners, gambling, adult) or use "
        "categories on their own instead of a tier. Lists update every 6 hours.", "",
    ]
    for title, rows in sections:
        lines += [f"## {title}", "", "| Header/Label | Source URL | What it blocks |", "|---|---|---|"]
        for header, fname, desc in rows:
            lines.append(f"| `{header}` | `{raw_url(repo, branch, fname)}` | {desc} |")
        lines.append("")
    text = "\n".join(lines)
    SOURCES_DOC.write_text(text, encoding="utf-8")
    if out:
        (out / "PFBLOCKERNG_SOURCES.md").write_text(text, encoding="utf-8")


def check_config(cfg: dict) -> None:
    headers = [r[0] for cid, c in cfg["categories"].items() for r in category_rows(cid, c)] + \
              [t["header"] for t in cfg["tiers"].values()] + ["Shield_Custom"]
    for h in headers:
        if not HEADER_RE.match(h):
            sys.exit(f"invalid pfBlockerNG Header/Label: {h!r}")
    if len(set(headers)) != len(headers):
        sys.exit("duplicate Header/Label in config")
    ids = [s["id"] for s in cfg["sources"]]
    if len(set(ids)) != len(ids):
        sys.exit("duplicate source id in config")
    for s in cfg["sources"]:
        if s["category"] not in cfg["categories"]:
            sys.exit(f"source {s['id']}: unknown category {s['category']!r}")
        if s["format"] not in {"hosts", "domains", "adblock"}:
            sys.exit(f"source {s['id']}: unknown format {s['format']!r}")
    for tid, t in cfg["tiers"].items():
        for cat in t["rules"]:
            if cat not in cfg["categories"]:
                sys.exit(f"tier {tid}: unknown category {cat!r}")
    overlap = set(cfg["tiers"]) & set(cfg["categories"])
    if overlap or "custom" in cfg["tiers"] or "custom" in cfg["categories"]:
        sys.exit(f"tier and category names must be unique: {overlap or 'custom'}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, help="directory to write the built lists to")
    ap.add_argument("--previous", type=Path, help="the currently published branch contents (fallbacks, diffs)")
    ap.add_argument("--repo", default="favoranu/pfsense", help="OWNER/REPO used in generated URLs")
    ap.add_argument("--branch", default="dnsbl", help="branch the lists are published to")
    ap.add_argument("--docs-only", action="store_true", help="only regenerate PFBLOCKERNG_SOURCES.md")
    args = ap.parse_args()

    cfg = json.loads(CONFIG.read_text(encoding="utf-8"))
    check_config(cfg)
    if args.docs_only:
        write_docs(cfg, args.repo, args.branch, None)
        return 0
    if not args.out:
        ap.error("--out is required unless --docs-only")
    previous = args.previous if args.previous and args.previous.is_dir() else None

    changed = build(args.out, previous, cfg, args.repo, args.branch)
    if gh_out := os.environ.get("GITHUB_OUTPUT"):
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"changed={'true' if changed else 'false'}\n")
    log(f"lists changed: {changed}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
