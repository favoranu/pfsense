# pfsense

pfSense personal enhancements for protection.

## Favoranu Shield: free DNSBL lists for pfBlockerNG

Favoranu Shield is a free, open DNS blocklist project built for pfBlockerNG.
It combines 37 openly licensed sources and runs them through its own
scoring, filtering and tiering, then publishes ready-to-use lists every 6 hours.
It's free for everyone, forever: a public repo, scheduled GitHub Actions and
`raw.githubusercontent.com` links, with no servers and no cost.

**Copy-paste source definitions (URL + Header/Label): [PFBLOCKERNG_SOURCES.md](PFBLOCKERNG_SOURCES.md)**

Live stats and the change history are published next to the lists:
[STATS.md](https://github.com/favoranu/pfsense/blob/dnsbl/STATS.md) and
[CHANGELOG.md](https://github.com/favoranu/pfsense/blob/dnsbl/CHANGELOG.md).

### What makes it different

- **Consensus scoring.** Every source has a weight: 2 for curated,
  high-confidence sources and 1 for broad ones. A domain's score is the sum of
  the weights of the sources that list it. The **Lite** and **Standard** tiers
  only take domains that a curated source, or several independent sources,
  agree on. One noisy list can't push false positives into them.
- **Clear tiers and categories.** Pick one tier (Lite, Standard or Strict), or
  build your own mix from 13 category lists: ads, tracking, telemetry, malware,
  phishing, scam, cryptojacking, stalkerware, DNS-bypass (DoH/VPN/proxy),
  dynamic DNS, link shorteners, gambling and adult.
- **Safe for wildcard blocking.** pfBlockerNG's wildcard mode blocks a domain
  and everything under it, so one bad entry can take out a whole site. The
  build never publishes a public suffix (from the
  [Public Suffix List](https://publicsuffix.org/), so things like `co.uk`,
  `github.io` or `blogspot.com` are never blocked outright) or a domain in
  [`config/protected.txt`](config/protected.txt) (google.com, microsoft.com,
  apple.com and other sites that must keep working). Their subdomains can
  still be blocked.
- **Smaller lists, same coverage.** Subdomains already covered by a listed
  parent are dropped, because wildcard blocking catches them anyway.
- **It never publishes a broken list.** If a source fails to download, or
  shrinks by more than half, its copy from the last good run is used. If a
  finished list shrinks by more than 30%, the previous version stays up.
  pfBlockerNG never gets an empty or gutted list.
- **Every change is visible.** Each run records per-list additions and
  removals in the changelog, and per-source health and unique contribution in
  the stats.
- **Licensed properly.** Only sources whose licenses allow redistribution are
  used (CC0, Unlicense, MIT, CC BY, CC BY-SA). The compiled lists are
  CC BY-SA 4.0, and every source is credited in `NOTICE.md` on the `dnsbl`
  branch.

### The lists

| Tier | Size (Dec 2026) | Use it when |
|---|---:|---|
| `Shield_Lite` | ~485k domains | You want almost no breakage, or have a small firewall |
| `Shield_Standard` | ~655k domains | **Recommended** for most networks |
| `Shield_Strict` | ~3.4M domains | You want maximum blocking and your firewall has plenty of RAM |

Category lists can be added on top of a tier, or used on their own. Bypass,
DynDNS, shorteners, gambling and adult are not in any tier, so add them if you
want them. The adult list is split into four parts because it's too big for
one GitHub file. Add all four.

### Set it up in pfBlockerNG

1. **Firewall > pfBlockerNG > DNSBL**: enable DNSBL, set the mode to
   **Python**, and turn on **Wildcard Blocking (TLD)**. The lists are built for
   wildcard blocking. Without it, subdomains of listed domains are not blocked.
2. **Firewall > pfBlockerNG > DNSBL > DNSBL Groups > Add**. Name the group
   (for example `FavoranuShield`) and set Action to `Unbound`.
3. Under **DNSBL Source Definitions**, add rows from
   [PFBLOCKERNG_SOURCES.md](PFBLOCKERNG_SOURCES.md): Format `Auto`, State `ON`,
   Source = the URL, Header/Label = the label.
4. Set **Update frequency** to every 4 or 8 hours, save, then run
   **Firewall > pfBlockerNG > Update > Force Reload: DNSBL**.

### How it's built

[`update-dnsbl.yml`](.github/workflows/update-dnsbl.yml) runs every 6 hours, on
demand (**Actions > Update Favoranu Shield lists > Run workflow**), and whenever
`config/`, `custom/` or the build script changes on `main`. It runs
[`scripts/build_dnsbl.py`](scripts/build_dnsbl.py), which:

1. downloads every source in [`config/sources.json`](config/sources.json) and
   reads hosts files, plain domain lists and Adblock `||domain^` rules;
2. scores each domain per category and builds the tiers from minimum scores;
3. removes public suffixes, protected domains and your allowlist, and adds
   your blocklist;
4. drops subdomains covered by a listed parent;
5. checks sizes against the last run, then publishes the lists, stats,
   changelog and attribution to the **`dnsbl` branch**. That branch is
   replaced each run (one commit, no history), so the repo stays small.

Run the offline tests with `python3 -m unittest discover tests`.

### Your own allow and block lists

- [`custom/allowlist.txt`](custom/allowlist.txt): domains to remove from every
  list. Use `*.example.com` to also remove all of its subdomains.
- [`custom/blocklist.txt`](custom/blocklist.txt): domains to add to every tier
  and to `custom.txt`.

Pushing either file to `main` rebuilds the lists right away. If you need to
unblock a subdomain whose parent is listed (for example `cdn.example.com`
when `example.com` is blocked), add it to pfBlockerNG's own DNSBL
whitelist as well, because wildcard blocking matches the parent.

### Adding a source

Add an entry to [`config/sources.json`](config/sources.json) with its URLs,
format (`hosts`, `domains` or `adblock`), category, weight and license. Use
only sources whose license allows redistribution and is compatible with
CC BY-SA 4.0. That rules out GPL-only and non-commercial (NC) sources. For
MIT sources, add their license text to [`licenses/`](licenses/). Then run
`python3 scripts/build_dnsbl.py --docs-only` to refresh the source
definitions.

### Credits

Inspired by [HaGeZi's DNS Blocklists](https://github.com/hagezi/dns-blocklists),
whose tiered approach to DNS blocking set the bar for this project. Favoranu
Shield is a separate project and does not use HaGeZi's lists.

Thanks to every upstream source listed in
[`config/sources.json`](config/sources.json), including AdAway, EasyList and
EasyPrivacy, abuse.ch URLhaus and ThreatFox, The Block List Project,
ShadowWhisperer, Université Toulouse Capitole's UT1 blacklists, Phishing.Database,
WindowsSpyBlocker, Perflyst, durablenapkin and NoCoin.

### License

- The compiled lists on the `dnsbl` branch: **CC BY-SA 4.0**. Each upstream
  source keeps its own license (see `NOTICE.md` on that branch).
- The scripts, workflow and config in this repo: **MIT**, see [`LICENSE`](LICENSE).
