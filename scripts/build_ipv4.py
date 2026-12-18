#!/usr/bin/env python3
"""Favoranu Shield IPv4: build pfBlockerNG IPv4 lists from many open sources.

Usage:
    python3 scripts/build_ipv4.py --out OUT_DIR [--previous PREV_DIR] [--repo OWNER/REPO] [--branch BRANCH]
    python3 scripts/build_ipv4.py --docs-only [--repo OWNER/REPO] [--branch BRANCH]

Pipeline (the IPv4 counterpart of build_dnsbl.py, see README.md):
  1. Download every source in config/ipv4_sources.json and parse it (one IPv4
     address or CIDR network per line, with comments, counts or ports after it)
     into normalized networks. Networks broader than a source's max_prefix
     (default /24) are dropped, so one bad line can't block a whole provider.
     A source with "format": "resolve" is a list of hostnames (encrypted DNS
     servers): each one is looked up and its current IPv4 addresses are used.
  2. Sanity-check each source. A failed download, or one that shrank by more
     than half since the last run, falls back to the cached copy from the last
     good run.
  3. Score every entry per category: the sum of the weights of the sources
     that list it. Tiers (lite / standard / strict) take each category at a
     minimum score.
  4. Cut out reserved ranges (private, loopback, CGNAT, multicast ...),
     protected networks (config/ipv4_protected.txt and
     config/ipv4_dns_resolvers.txt plus the live Cloudflare, Fastly, GitHub
     and public DNS resolver ranges) and the allowlist
     (custom/ipv4_allowlist.txt), and add custom/ipv4_blocklist.txt.
     A category marked "resolvers" (ShieldIP_DoH) is the one exception: its
     job is to block DNS resolvers, so they are not cut out of it.
  5. Merge overlapping and adjacent entries into the fewest CIDR networks.
  6. Refuse to publish a list that shrank by more than 30% since the last run,
     then write the lists, stats, a changelog, attribution and the
     pfBlockerNG source definitions.

Standard library only, so it runs on a stock GitHub Actions runner.
"""

from __future__ import annotations

import argparse
import bisect
import collections
import datetime as dt
import ipaddress
import json
import os
import re
import shutil
import socket
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_dnsbl as common  # noqa: E402  (shared download, cache and logging helpers)
from build_dnsbl import fetch, log, raw_url, read_gz_set, read_list, read_published, warn, write_gz_set  # noqa: E402

ROOT = common.ROOT
CONFIG = ROOT / "config" / "ipv4_sources.json"
PROTECTED = ROOT / "config" / "ipv4_protected.txt"
RESOLVERS = ROOT / "config" / "ipv4_dns_resolvers.txt"
ALLOWLIST = ROOT / "custom" / "ipv4_allowlist.txt"
BLOCKLIST = ROOT / "custom" / "ipv4_blocklist.txt"
SOURCES_DOC = ROOT / "PFBLOCKERNG_SOURCES_IPV4.md"

PROJECT = "Favoranu Shield IPv4"
LIST_LICENSE = common.LIST_LICENSE
DEFAULT_MAX_PREFIX = 24  # nothing broader than a /24 from a source
RESOLVE_WORKERS = 64     # parallel lookups for "resolve" sources
HOSTNAME_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

SOURCE_MIN_RATIO = common.SOURCE_MIN_RATIO
OUTPUT_MIN_RATIO = common.OUTPUT_MIN_RATIO
MAX_FILE_BYTES = common.MAX_FILE_BYTES
CHANGELOG_KEEP = common.CHANGELOG_KEEP

# IANA special-purpose and other never-routable IPv4 space (RFC 6890 and
# friends). Nothing in here is ever published.
RESERVED = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24",
    "192.88.99.0/24", "192.168.0.0/16", "192.175.48.0/24", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
]

Interval = tuple[int, int]


# --------------------------------------------------------------------------- parsing

def normalize(token: str, max_prefix: int = 0) -> str | None:
    """Return the canonical text of one IPv4 address or network, or None.

    Accepts "1.2.3.4", "1.2.3.4/24" (host bits are cleared), "1.2.3.4:443" and
    "1.2.3.4/32". Single addresses are written without "/32".
    """
    token = token.strip().strip(",;\"'")
    if ":" in token and token.count(":") == 1:      # ip:port
        token = token.split(":", 1)[0]
    if not token or not token[0].isdigit():
        return None
    try:
        net = ipaddress.IPv4Network(token, strict=False)
    except ValueError:
        return None
    if net.prefixlen < max_prefix:
        return None
    return str(net.network_address) if net.prefixlen == 32 else str(net)


def parse(text: str, max_prefix: int = DEFAULT_MAX_PREFIX) -> tuple[set[str], int]:
    """Parse a list of IPv4 entries. Returns (entries, number dropped as too broad)."""
    out: set[str] = set()
    too_broad = 0
    for line in text.splitlines():
        line = line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        token = line.split()[0]
        entry = normalize(token, max_prefix)
        if entry:
            out.add(entry)
        elif normalize(token) is not None:
            too_broad += 1
    return out, too_broad


def split_hosts(text: str) -> tuple[set[str], set[str]]:
    """Split a hostname list into (IPv4 entries written as addresses, hostnames to look up)."""
    entries: set[str] = set()
    names: set[str] = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        token = line.split()[-1].lower().strip(".")
        if token.startswith("*."):
            token = token[2:]
        entry = normalize(token, 32) if token[:1].isdigit() else None
        if entry:
            entries.add(entry)
        elif HOSTNAME_RE.match(token):
            names.add(token)
    return entries, names


def lookup_ipv4(name: str) -> set[str]:
    try:
        infos = socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return set()
    return {info[4][0] for info in infos}


def resolve(text: str, lookup=lookup_ipv4) -> set[str]:
    """IPv4 addresses for a hostname list: listed addresses plus each name's current A records."""
    entries, names = split_hosts(text)
    with ThreadPoolExecutor(max_workers=RESOLVE_WORKERS) as pool:
        for addrs in pool.map(lookup, sorted(names)):
            entries |= {e for e in (normalize(a, 32) for a in addrs) if e}
    return entries


def parse_protected(text: str, fmt: str, keys: list[str] | None = None) -> set[str]:
    if fmt == "plain":
        return parse(text, 0)[0]
    data = json.loads(text)
    if fmt == "github_meta":
        raw = [c for k in (keys or []) for c in data.get(k, [])]
    elif fmt == "fastly_json":
        raw = data.get("addresses", [])
    else:
        raise ValueError(f"unknown protected format {fmt!r}")
    return {e for e in (normalize(c) for c in raw) if e}


# --------------------------------------------------------------------------- interval math

def to_interval(entry: str) -> Interval:
    net = ipaddress.IPv4Network(entry, strict=False)
    return int(net.network_address), int(net.broadcast_address)


def merge(intervals) -> list[Interval]:
    """Sort and merge overlapping or adjacent intervals."""
    out: list[list[int]] = []
    for s, e in sorted(intervals):
        if out and s <= out[-1][1] + 1:
            if e > out[-1][1]:
                out[-1][1] = e
        else:
            out.append([s, e])
    return [(s, e) for s, e in out]


def subtract(a: list[Interval], b: list[Interval]) -> list[Interval]:
    """a minus b, both merged and sorted."""
    out: list[Interval] = []
    j = 0
    for s, e in a:
        while j < len(b) and b[j][1] < s:
            j += 1
        k, cur = j, s
        while k < len(b) and b[k][0] <= e:
            if b[k][0] > cur:
                out.append((cur, b[k][0] - 1))
            cur = max(cur, b[k][1] + 1)
            k += 1
        if cur <= e:
            out.append((cur, e))
    return out


class IntervalSet:
    """Fast "does this range touch the set" lookups."""

    def __init__(self, intervals: list[Interval]):
        self.iv = intervals
        self.starts = [s for s, _ in intervals]

    def overlaps(self, s: int, e: int) -> bool:
        i = bisect.bisect_right(self.starts, e) - 1
        return i >= 0 and self.iv[i][1] >= s


def to_cidrs(intervals: list[Interval]) -> list[str]:
    out = []
    for s, e in intervals:
        for net in ipaddress.summarize_address_range(ipaddress.IPv4Address(s), ipaddress.IPv4Address(e)):
            out.append(str(net.network_address) if net.prefixlen == 32 else str(net))
    return out


def size(intervals: list[Interval]) -> int:
    return sum(e - s + 1 for s, e in intervals)


# --------------------------------------------------------------------------- sources

def load_sources(cfg: dict, previous: Path | None, cache_out: Path,
                 prev_stats: dict) -> tuple[dict[str, set[str]], dict[str, dict]]:
    ua = cfg["user_agent"]
    data: dict[str, set[str]] = {}
    status: dict[str, dict] = {}
    prev_counts = {s["id"]: s.get("entries", 0) for s in prev_stats.get("sources", [])}
    for src in cfg["sources"]:
        sid = src["id"]
        cached = read_gz_set(previous / "cache" / f"{sid}.txt.gz") if previous else set()
        too_broad = 0
        try:
            entries: set[str] = set()
            for url in src["urls"]:
                if src.get("format") == "resolve":
                    entries |= resolve(fetch(url, ua))
                    continue
                got, broad = parse(fetch(url, ua), src.get("max_prefix", DEFAULT_MAX_PREFIX))
                entries |= got
                too_broad += broad
            if not entries:
                raise RuntimeError("no IPv4 entries parsed")
            before = prev_counts.get(sid, 0)
            if before and len(entries) < before * SOURCE_MIN_RATIO:
                raise RuntimeError(f"shrank from {before} to {len(entries)} entries")
            state = "ok"
        except Exception as exc:  # noqa: BLE001 - fall back, report, carry on
            if cached:
                entries, state = cached, "cached"
                warn(f"source {sid}: {exc}; using the copy from the last good run")
            else:
                entries, state = set(), "failed"
                warn(f"source {sid}: {exc}; no cached copy, skipped this run")
        data[sid] = entries
        status[sid] = {"state": state, "too_broad": too_broad}
        if entries:
            write_gz_set(cache_out / f"{sid}.txt.gz", entries)
        log(f"{state:6} {sid}: {len(entries)}")
    return data, status


def read_entries(path: Path) -> set[str]:
    return {e for e in (normalize(x) for x in read_list(path)) if e}


def load_protected(cfg: dict, previous: Path | None,
                   cache_out: Path) -> tuple[set[str], set[str], dict[str, dict]]:
    """Static protected networks plus the live ranges of CDNs, DNS resolvers and GitHub.

    Returns (shared, resolvers, status): resolvers holds the public DNS resolver
    ranges, kept apart because the ShieldIP_DoH list is allowed to block them.
    """
    entries = read_entries(PROTECTED)
    resolvers = read_entries(RESOLVERS)
    status = {"static": {"state": "ok", "entries": len(entries)},
              "static_resolvers": {"state": "ok", "entries": len(resolvers)}}
    for p in cfg.get("protected_sources", []):
        pid = f"protected_{p['id']}"
        try:
            got = parse_protected(fetch(p["url"], cfg["user_agent"]), p["format"], p.get("keys"))
            if not got:
                raise RuntimeError("no IPv4 entries parsed")
            state = "ok"
        except Exception as exc:  # noqa: BLE001
            got = read_gz_set(previous / "cache" / f"{pid}.txt.gz") if previous else set()
            state = "cached" if got else "failed"
            warn(f"protected source {p['id']}: {exc}; "
                 + ("using the copy from the last good run" if got else "only the static list protects it this run"))
        if got:
            write_gz_set(cache_out / f"{pid}.txt.gz", got)
        (resolvers if p.get("resolvers") else entries).update(got)
        status[p["id"]] = {"state": state, "entries": len(got)}
        log(f"{state:6} {pid}: {len(got)}")
    return entries, resolvers, status


# --------------------------------------------------------------------------- build

def build(out: Path, previous: Path | None, cfg: dict, repo: str, branch: str) -> bool:
    out.mkdir(parents=True, exist_ok=True)
    (out / "cache").mkdir(parents=True, exist_ok=True)
    prev_stats = {}
    if previous and (previous / "stats.json").exists():
        prev_stats = json.loads((previous / "stats.json").read_text(encoding="utf-8"))

    data, src_status = load_sources(cfg, previous, out / "cache", prev_stats)
    shared_entries, resolver_entries, prot_status = load_protected(cfg, previous, out / "cache")

    scores: dict[str, collections.Counter] = {c: collections.Counter() for c in cfg["categories"]}
    seen: dict[str, collections.Counter] = {c: collections.Counter() for c in cfg["categories"]}
    for src in cfg["sources"]:
        cat = src["category"]
        for d in data[src["id"]]:
            scores[cat][d] += src["weight"]
            seen[cat][d] += 1
    for src in cfg["sources"]:
        ent = data[src["id"]]
        src_status[src["id"]].update(
            entries=len(ent),
            unique=sum(1 for d in ent if seen[src["category"]][d] == 1),
        )

    reserved = merge(to_interval(r) for r in RESERVED)
    shared = merge(to_interval(p) for p in shared_entries)
    protected = merge(to_interval(p) for p in shared_entries | resolver_entries)
    allow = merge(to_interval(a) for a in (normalize(x) for x in read_list(ALLOWLIST)) if a)
    custom = {e for e in (normalize(x) for x in read_list(BLOCKLIST)) if e}
    checks = [("reserved", IntervalSet(reserved)), ("protected", IntervalSet(protected)),
              ("allowlist", IntervalSet(allow))]
    removed = collections.Counter()

    def finish(entries: set[str], track: bool = False, resolvers: bool = False) -> list[Interval]:
        ivs = [to_interval(e) for e in entries]
        if track:
            for s, e in ivs:
                for why, ivset in checks:
                    if ivset.overlaps(s, e):
                        removed[why] += 1
                        break
        result = merge(ivs)
        for cut in (reserved, shared if resolvers else protected, allow):
            if cut:
                result = subtract(result, cut)
        return result

    outputs: dict[str, dict] = {}
    for tier, t in cfg["tiers"].items():
        ent = {d for cat, need in t["rules"].items() for d, s in scores[cat].items() if s >= need}
        outputs[tier] = {"header": t["header"], "description": t["description"], "kind": "tier",
                         "intervals": finish(ent | custom, track=(tier == "strict"))}
    static_resolvers = read_entries(RESOLVERS)
    for cat, c in cfg["categories"].items():
        ent = set(scores[cat]) | (static_resolvers if c.get("resolvers") else set())
        outputs[cat] = {"header": c["header"], "description": c["description"], "kind": "category",
                        "intervals": finish(ent, resolvers=bool(c.get("resolvers")))}
    outputs["custom"] = {"header": "ShieldIP_Custom", "kind": "custom",
                         "description": "Your own entries from custom/ipv4_blocklist.txt",
                         "intervals": finish(custom)}

    now = dt.datetime.now(dt.timezone.utc)
    stamp = now.strftime("%Y-%m-%d %H:%M UTC")
    prev_lists = {l["id"]: l.get("entries", 0) for l in prev_stats.get("lists", [])}
    changes, list_stats, changed = {}, [], False
    for lid, o in outputs.items():
        target = out / f"{lid}.txt"
        prev_file = previous / f"{lid}.txt" if previous else None
        lines = to_cidrs(o["intervals"])
        addresses = size(o["intervals"])
        before = prev_lists.get(lid, 0)
        body = "\n".join([
            f"# Title: {PROJECT} - {o['header']}",
            f"# Description: {o['description']}",
            f"# Homepage: https://github.com/{repo}",
            f"# License: {LIST_LICENSE}. Sources and their licenses: NOTICE.md",
            f"# Updated: {stamp}",
            f"# Entries: {len(lines)} ({addresses} addresses)",
            "# Format: one IPv4 address or CIDR network per line, for pfBlockerNG IP > IPv4.",
            "#",
            *lines,
        ]) + "\n"
        reason = None
        if lid != "custom" and before and len(lines) < before * OUTPUT_MIN_RATIO:
            reason = f"shrank from {before} to {len(lines)} entries"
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
        new = set(lines)
        added, dropped = len(new - old), len(old - new)
        if added or dropped or not old:
            changed = True
        changes[lid] = {"added": added, "removed": dropped}
        target.write_text(body, encoding="utf-8")
        list_stats.append({"id": lid, "header": o["header"], "kind": o["kind"], "entries": len(lines),
                           "addresses": addresses, "added": added, "removed": dropped})
        log(f"list {lid}: {len(lines)} entries, {addresses} addresses (+{added} / -{dropped})")

    stats = {
        "project": PROJECT,
        "updated": now.isoformat(timespec="seconds"),
        "lists": list_stats,
        "sources": [{"id": s["id"], "category": s["category"], "weight": s["weight"],
                     "license": s["license"], **src_status[s["id"]]} for s in cfg["sources"]],
        "protected_sources": prot_status,
        "removed_by_safety_filters": dict(removed),
        "warnings": list(common._warnings),
    }
    (out / "stats.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
    write_stats_md(out, stats, stamp)
    write_changelog(out, previous, stamp, changes, changed)
    write_notice(out, cfg)
    write_docs(cfg, repo, branch, out)
    common.write_branch_readme(
        out, f"{PROJECT}: IP blocklists for pfBlockerNG",
        [f"Free, open IPv4 blocklists built by {PROJECT} from openly licensed threat sources, with "
         "consensus scoring, tiers and categories. Reserved ranges, the DNS root servers, Cloudflare, "
         "Fastly and GitHub are never blocked, and public DNS resolvers are only in ShieldIP_DoH, the "
         "list made to block them. Pick one tier (Lite, Standard or "
         "Strict) and add category lists on top if you want them."],
        ["1. **Firewall > pfBlockerNG > IP**: Inbound interface = WAN, Outbound interface = your LAN(s).",
         "2. **IP > IPv4 > Add**: alias `FavoranuShield_Both`, Action `Deny Both`. Add your tier "
         "(and `ShieldIP_Custom` if you use it).",
         "3. Optional: alias `FavoranuShield_In`, Action `Deny Inbound`, for scanners, Tor and proxies.",
         "4. For each row: Format `Auto`, State `ON`, Source = the URL, Header/Label = the label. "
         "Update every 4 or 8 hours, save, then **Update > Force Reload: IP**."],
        stats, repo, branch, "PFBLOCKERNG_SOURCES_IPV4.md", stamp)
    if previous and not (previous / "README.md").exists():
        changed = True  # publish the branch README even if no list changed
    return changed


# --------------------------------------------------------------------------- reports

def write_stats_md(out: Path, stats: dict, stamp: str) -> None:
    lines = [f"# {PROJECT} stats", "", f"Updated {stamp}.", "",
             "## Lists", "",
             "| List | Header/Label | Entries | Addresses | Change this run |", "|---|---|---:|---:|---|"]
    for l in stats["lists"]:
        ch = f"held back: {l['held_back']}" if "held_back" in l else f"+{l['added']:,} / -{l['removed']:,}"
        addr = f"{l['addresses']:,}" if "addresses" in l else "-"
        lines.append(f"| `{l['id']}.txt` | `{l['header']}` | {l['entries']:,} | {addr} | {ch} |")
    lines += ["", "## Sources", "",
              "Unique = entries in this source that no other source in the same category lists. "
              "Too broad = networks dropped for being wider than the source's limit.", "",
              "| Source | Category | Weight | License | Status | Entries | Unique | Too broad |",
              "|---|---|---:|---|---|---:|---:|---:|"]
    for s in stats["sources"]:
        lines.append(f"| {s['id']} | {s['category']} | {s['weight']} | {s['license']} | {s['state']} | "
                     f"{s.get('entries', 0):,} | {s.get('unique', 0):,} | {s.get('too_broad', 0):,} |")
    lines += ["", "## Protected ranges", "", "| Source | Status | Networks |", "|---|---|---:|"]
    for pid, p in stats["protected_sources"].items():
        lines.append(f"| {pid} | {p['state']} | {p['entries']:,} |")
    r = stats["removed_by_safety_filters"]
    lines += ["", "## Safety filters (strict tier)", "",
              "Entries that touched a filtered range. They are trimmed around it, or dropped when fully inside.", "",
              f"- Reserved and private ranges: {r.get('reserved', 0):,}",
              f"- Protected networks (CDNs, DNS resolvers, GitHub): {r.get('protected', 0):,}",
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
    lines = [f"# {PROJECT} changelog", "",
             "Entries (addresses or networks) added / removed per list on each update (newest first).", ""]
    for h in history:
        parts = [f"{k} +{v['added']:,}/-{v['removed']:,}" for k, v in h["changes"].items()
                 if v["added"] or v["removed"]]
        lines.append(f"- **{h['date']}**: " + (", ".join(parts) if parts else "no changes"))
    (out / "CHANGELOG.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_notice(out: Path, cfg: dict) -> None:
    lines = [
        f"# {PROJECT}: notice and attribution", "",
        f"The lists in this branch are a compilation built by {PROJECT}'s own scoring, filtering, "
        f"aggregation and tiering pipeline from the open sources below. The compiled lists are licensed under "
        f"{LIST_LICENSE}, which is compatible with every source's license. Each source keeps its own license "
        "and copyright; full credit for the underlying data goes to them.", "",
        "| Source | Category | License | Homepage |", "|---|---|---|---|",
    ]
    for s in cfg["sources"]:
        lines.append(f"| {s['id']} | {s['category']} | {s['license']} | {s['homepage']} |")
    lines += ["", "The Cloudflare, Fastly and GitHub ranges are used only to keep those addresses out of the "
              "lists and are not redistributed. The public DNS resolver ranges are kept out of every list "
              "except ShieldIP_DoH.", "",
              "MIT- and BSD-licensed sources require their copyright and permission notice to accompany copies; "
              "those notices are in `licenses/`.", "",
              "This branch is rebuilt automatically by GitHub Actions. Do not edit it by hand.", ""]
    (out / "NOTICE.md").write_text("\n".join(lines), encoding="utf-8")
    if common.LICENSES_DIR.exists():
        shutil.copytree(common.LICENSES_DIR, out / "licenses", dirs_exist_ok=True)


DIRECTION_TEXT = {"inbound": "Inbound (WAN)", "outbound": "Outbound (LAN)", "both": "Both"}


def write_docs(cfg: dict, repo: str, branch: str, out: Path | None) -> None:
    lines = [
        f"# {PROJECT}: pfBlockerNG IPv4 source definitions", "",
        "<!-- Generated by scripts/build_ipv4.py from config/ipv4_sources.json. Edit that, not this file. -->", "",
        "Add these under **Firewall > pfBlockerNG > IP > IPv4 > Add**. In pfBlockerNG the Action belongs to "
        "the alias, not the row, so make one alias per action: for example `FavoranuShield_Both` with Action "
        "`Deny Both` for your tier and custom list, and `FavoranuShield_In` with Action `Deny Inbound` for the "
        "inbound-only add-ons. For each row: Format `Auto`, State `ON`, Source = the URL, "
        "Header/Label = the label.", "",
        "Pick **one** tier: it holds inbound attackers and outbound C2 servers, so `Deny Both` fits it. The "
        "tiers already include the attacker and C2 categories (Strict also has scanners), so only add the "
        "category lists a tier leaves out (scanners, Tor, proxies), or use categories on their own instead of "
        "a tier. Lists update every 6 hours.", "",
        "## Tiers (pick ONE)", "",
        "| Header/Label | Source URL | Suggested action | What it blocks |", "|---|---|---|---|",
    ]
    for tid, t in cfg["tiers"].items():
        lines.append(f"| `{t['header']}` | `{raw_url(repo, branch, tid + '.txt')}` | Deny Both | {t['description']} |")
    lines += ["", "## Category lists (optional add-ons)", "",
              "| Header/Label | Source URL | Direction / suggested action | What it blocks |", "|---|---|---|---|"]
    action = {"inbound": "Deny Inbound", "outbound": "Deny Outbound", "both": "Deny Both"}
    for cid, c in cfg["categories"].items():
        d = c.get("direction", "both")
        lines.append(f"| `{c['header']}` | `{raw_url(repo, branch, cid + '.txt')}` | "
                     f"{DIRECTION_TEXT[d]}: {action[d]} | {c['description']} |")
    lines += ["", "## Your own list", "",
              "| Header/Label | Source URL | Suggested action | What it blocks |", "|---|---|---|---|",
              f"| `ShieldIP_Custom` | `{raw_url(repo, branch, 'custom.txt')}` | Deny Both | "
              "Your own entries from custom/ipv4_blocklist.txt |", ""]
    text = "\n".join(lines)
    SOURCES_DOC.write_text(text, encoding="utf-8")
    if out:
        (out / "PFBLOCKERNG_SOURCES_IPV4.md").write_text(text, encoding="utf-8")


def check_config(cfg: dict) -> None:
    headers = [c["header"] for c in cfg["categories"].values()] + \
              [t["header"] for t in cfg["tiers"].values()] + ["ShieldIP_Custom"]
    for h in headers:
        if not common.HEADER_RE.match(h):
            sys.exit(f"invalid pfBlockerNG Header/Label: {h!r}")
    if len(set(headers)) != len(headers):
        sys.exit("duplicate Header/Label in config")
    ids = [s["id"] for s in cfg["sources"]] + [f"protected_{p['id']}" for p in cfg.get("protected_sources", [])]
    if len(set(ids)) != len(ids):
        sys.exit("duplicate source id in config")
    for s in cfg["sources"]:
        if s["category"] not in cfg["categories"]:
            sys.exit(f"source {s['id']}: unknown category {s['category']!r}")
        if not 8 <= s.get("max_prefix", DEFAULT_MAX_PREFIX) <= 32:
            sys.exit(f"source {s['id']}: max_prefix must be 8 to 32")
        if s.get("format", "plain") not in {"plain", "resolve"}:
            sys.exit(f"source {s['id']}: unknown format {s['format']!r}")
    for c in cfg["categories"].values():
        if c.get("direction", "both") not in DIRECTION_TEXT:
            sys.exit(f"category {c['header']}: unknown direction {c.get('direction')!r}")
    for tid, t in cfg["tiers"].items():
        if any(cfg["categories"][cat].get("resolvers") for cat in t["rules"] if cat in cfg["categories"]):
            sys.exit(f"tier {tid}: a resolvers category can't be part of a tier")
    for p in cfg.get("protected_sources", []):
        if p["format"] not in {"plain", "github_meta", "fastly_json"}:
            sys.exit(f"protected source {p['id']}: unknown format {p['format']!r}")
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
    ap.add_argument("--branch", default="ipv4", help="branch the lists are published to")
    ap.add_argument("--docs-only", action="store_true", help="only regenerate PFBLOCKERNG_SOURCES_IPV4.md")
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
