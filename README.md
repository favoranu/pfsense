# Favoranu Shield IPv4: IP blocklists for pfBlockerNG

Free, open IPv4 blocklists built by Favoranu Shield IPv4 from openly licensed threat sources, with consensus scoring, tiers and categories. Reserved ranges, the DNS root servers, Cloudflare, Fastly and GitHub are never blocked, and public DNS resolvers are only in ShieldIP_DoH, the list made to block them. Pick one tier (Lite, Standard or Strict) and add category lists on top if you want them.

Updated 2026-12-19 12:50 UTC. Rebuilt automatically every 6 hours; do not edit this branch by hand.

**Copy-paste source definitions: [PFBLOCKERNG_SOURCES_IPV4.md](PFBLOCKERNG_SOURCES_IPV4.md)**

## Lists

| Header/Label | Entries | Source URL |
|---|---:|---|
| `ShieldIP_Lite` | 52,086 | `https://raw.githubusercontent.com/favoranu/pfsense/ipv4/lite.txt` |
| `ShieldIP_Standard` | 84,891 | `https://raw.githubusercontent.com/favoranu/pfsense/ipv4/standard.txt` |
| `ShieldIP_Strict` | 240,689 | `https://raw.githubusercontent.com/favoranu/pfsense/ipv4/strict.txt` |
| `ShieldIP_Attackers` | 109,499 | `https://raw.githubusercontent.com/favoranu/pfsense/ipv4/attackers.txt` |
| `ShieldIP_C2` | 114,845 | `https://raw.githubusercontent.com/favoranu/pfsense/ipv4/c2.txt` |
| `ShieldIP_Scanners` | 49,030 | `https://raw.githubusercontent.com/favoranu/pfsense/ipv4/scanners.txt` |
| `ShieldIP_Tor` | 744 | `https://raw.githubusercontent.com/favoranu/pfsense/ipv4/tor.txt` |
| `ShieldIP_Proxies` | 1,192 | `https://raw.githubusercontent.com/favoranu/pfsense/ipv4/proxies.txt` |
| `ShieldIP_DoH` | 1,340 | `https://raw.githubusercontent.com/favoranu/pfsense/ipv4/doh.txt` |
| `ShieldIP_Custom` | 0 | `https://raw.githubusercontent.com/favoranu/pfsense/ipv4/custom.txt` |

## Set it up in pfBlockerNG

1. **Firewall > pfBlockerNG > IP**: Inbound interface = WAN, Outbound interface = your LAN(s).
2. **IP > IPv4 > Add**: alias `FavoranuShield_Both`, Action `Deny Both`. Add your tier (and `ShieldIP_Custom` if you use it).
3. Optional: alias `FavoranuShield_In`, Action `Deny Inbound`, for scanners, Tor and proxies.
4. For each row: Format `Auto`, State `ON`, Source = the URL, Header/Label = the label. Update every 4 or 8 hours, save, then **Update > Force Reload: IP**.

## More

- [STATS.md](STATS.md): list sizes, per-source health and safety filter counts
- [CHANGELOG.md](CHANGELOG.md): what was added and removed on each update
- [NOTICE.md](NOTICE.md): sources, their licenses and attribution
- How it's built, allowlists and the full documentation: https://github.com/favoranu/pfsense#readme

The lists are licensed under CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/).
