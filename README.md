# pfsense

pfSense personal enhancements for protection via pfBlockerNG.

## Favoranu Shield: free DNSBL lists for pfBlockerNG

Favoranu Shield is a free, open DNS blocklist project built for pfBlockerNG.
It combines 35 openly licensed sources and runs them through its own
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

## Favoranu Shield IPv4: free IP blocklists for pfBlockerNG

The IPv4 counterpart of the DNSBL lists, for pfBlockerNG's **IP > IPv4**
feeds. It uses the same approach: openly licensed sources, its own consensus
scoring, tiers and categories, strict safety filters, and a rebuild every 6
hours published to the **`ipv4` branch**.

**Copy-paste source definitions (URL + Header/Label + action): [PFBLOCKERNG_SOURCES_IPV4.md](PFBLOCKERNG_SOURCES_IPV4.md)**

Live stats and the change history:
[STATS.md](https://github.com/favoranu/pfsense/blob/ipv4/STATS.md) and
[CHANGELOG.md](https://github.com/favoranu/pfsense/blob/ipv4/CHANGELOG.md).

### The IPv4 lists

| Tier | Size (Dec 2026) | Use it when |
|---|---:|---|
| `ShieldIP_Lite` | ~50k entries | You want almost no false positives |
| `ShieldIP_Standard` | ~82k entries | **Recommended** for most networks |
| `ShieldIP_Strict` | ~240k entries | You want maximum blocking and will allowlist when needed |

Category lists, to add on top of a tier or use on their own:

| List | Direction | What it blocks |
|---|---|---|
| `ShieldIP_Attackers` | Inbound | Hosts seen brute-forcing, exploiting or attacking honeypots and servers |
| `ShieldIP_C2` | Outbound | Malware command-and-control, botnet controllers and malware hosting |
| `ShieldIP_Scanners` | Inbound | Mass internet scanners (in Strict, not in Lite or Standard) |
| `ShieldIP_Tor` | Inbound | Tor exit relays (in no tier) |
| `ShieldIP_Proxies` | Inbound | Open proxies and VPN exits seen connecting to honeypots (in no tier) |
| `ShieldIP_DoH` | Outbound | Encrypted DNS (DoH and DoT) servers and public DNS resolvers, so devices can't get around your DNS filter (in no tier) |

`ShieldIP_DoH` is the IP-level partner of the `Shield_Bypass` DNSBL list. It
combines ShadowWhisperer's public resolver list, the well-known resolvers in
[`config/ipv4_dns_resolvers.txt`](config/ipv4_dns_resolvers.txt) and the
current addresses of every DoH hostname in UT1's DoH list, looked up fresh on
each build. Cloudflare's shared ranges stay out of it, so Cloudflare Zero
Trust and WARP keep working. Use it with Action `Alias Deny` and your own
rule on the networks that must use your DNS, and put any rule that allows
your upstream resolver above it.

### What keeps it safe

- **Consensus scoring.** As with DNSBL, every source has a weight (2 curated,
  1 broad) and an address's score is the sum of the sources that list it.
  Lite needs a score of 3 for attackers; Standard needs 2. C2 servers need a
  curated source (such as ThreatFox) in both.
- **Never blocks what must keep working.** Private, loopback, CGNAT,
  multicast, documentation and other reserved ranges are cut out of every
  list. So are major public DNS resolvers (Cloudflare, Google, Quad9,
  OpenDNS, AdGuard, NextDNS and more), the DNS root servers, the shared CDN
  ranges of Cloudflare and Fastly, and GitHub, so pfBlockerNG can always
  download these lists. The Cloudflare, Fastly, GitHub and resolver ranges are
  refreshed from their official lists every run, on top of the static
  [`config/ipv4_protected.txt`](config/ipv4_protected.txt) and
  [`config/ipv4_dns_resolvers.txt`](config/ipv4_dns_resolvers.txt). A listed
  network that overlaps a protected one is trimmed around it, not published
  whole. The one exception is `ShieldIP_DoH`, which exists to block DNS
  resolvers, so they stay in that list only.
- **No huge blocks.** A source may only contribute networks of /24 or
  smaller. A wider line (a whole hosting provider, for example) is dropped
  and counted in the stats, so one bad upstream line can't cut you off from
  thousands of real sites.
- **Compact lists.** Overlapping and adjacent entries are merged into the
  fewest CIDR networks.
- **Same guards as DNSBL.** A failed or gutted source falls back to its last
  good copy, and a list that shrinks by more than 30% is held back.

### Set it up in pfBlockerNG (IPv4)

1. **Firewall > pfBlockerNG > IP**: make sure the Inbound interface is your
   WAN and the Outbound interface is your LAN(s), and save.
2. **Firewall > pfBlockerNG > IP > IPv4 > Add**. Name the alias
   `FavoranuShield_Both` and set **Action** to `Deny Both`. Add your tier
   (and `ShieldIP_Custom` if you use it) as source rows from
   [PFBLOCKERNG_SOURCES_IPV4.md](PFBLOCKERNG_SOURCES_IPV4.md): Format `Auto`,
   State `ON`, Source = the URL, Header/Label = the label.
3. Optional: add a second alias `FavoranuShield_In` with **Action**
   `Deny Inbound` for the inbound-only add-ons (scanners, Tor, proxies).
4. Set **Update frequency** to every 4 or 8 hours, save, then run
   **Firewall > pfBlockerNG > Update > Force Reload: IP**.

Spamhaus DROP is not included because its terms don't allow
redistribution. pfBlockerNG offers it directly under **Feeds** if you want it
alongside these lists.

### IPv4 build, allow and block lists

[`update-ipv4.yml`](.github/workflows/update-ipv4.yml) runs every 6 hours,
on demand (**Actions > Update Favoranu Shield IPv4 lists > Run workflow**),
and whenever the IPv4 config, custom lists or build scripts change on `main`.
It runs [`scripts/build_ipv4.py`](scripts/build_ipv4.py) with the sources in
[`config/ipv4_sources.json`](config/ipv4_sources.json).

- [`custom/ipv4_allowlist.txt`](custom/ipv4_allowlist.txt): addresses or
  networks to remove from every IPv4 list.
- [`custom/ipv4_blocklist.txt`](custom/ipv4_blocklist.txt): addresses or
  networks to add to every IPv4 tier and to `custom.txt`.

To add an IPv4 source, add an entry to `config/ipv4_sources.json` with its
URLs, category, weight and license (same license rules as DNSBL: no GPL-only
or NC sources), then run `python3 scripts/build_ipv4.py --docs-only`.

## Credits

Inspired by [HaGeZi's DNS Blocklists](https://github.com/hagezi/dns-blocklists),
whose tiered approach to DNS blocking set the bar for this project. Favoranu
Shield is a separate project and does not use HaGeZi's lists.

Thanks to every upstream source listed in
[`config/sources.json`](config/sources.json), including AdAway, EasyList and
EasyPrivacy, The Block List Project,
ShadowWhisperer, Université Toulouse Capitole's UT1 blacklists, Phishing.Database,
WindowsSpyBlocker, Perflyst, durablenapkin and NoCoin. The IPv4 lists build on
[`config/ipv4_sources.json`](config/ipv4_sources.json): ShadowWhisperer's
honeypot feeds, IPsum and Maltrail, ThreatFox by abuse.ch, Critical Path
Security, Romain Marcoux's malicious IP lists and the Tor Project.

## License

- The compiled lists on the `dnsbl` and `ipv4` branches: **CC BY-SA 4.0**.
  Each upstream source keeps its own license (see `NOTICE.md` on each branch).
- The scripts, workflow and config in this repo: **MIT**, see [`LICENSE`](LICENSE).
