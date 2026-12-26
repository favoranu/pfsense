# Favoranu Shield IPv4 stats

Updated 2026-12-26 13:50 UTC.

## Lists

| List | Header/Label | Entries | Addresses | Change this run |
|---|---|---:|---:|---|
| `lite.txt` | `ShieldIP_Lite` | 55,497 | 61,697 | +293 / -59 |
| `standard.txt` | `ShieldIP_Standard` | 88,275 | 104,357 | +488 / -183 |
| `strict.txt` | `ShieldIP_Strict` | 246,826 | 557,518 | +1,004 / -972 |
| `attackers.txt` | `ShieldIP_Attackers` | 121,049 | 181,725 | +914 / -736 |
| `c2.txt` | `ShieldIP_C2` | 121,150 | 132,074 | +347 / -381 |
| `scanners.txt` | `ShieldIP_Scanners` | 49,186 | 313,061 | +4 / -16 |
| `tor.txt` | `ShieldIP_Tor` | 738 | 1,346 | +5 / -3 |
| `proxies.txt` | `ShieldIP_Proxies` | 1,192 | 13,137 | +0 / -0 |
| `doh.txt` | `ShieldIP_DoH` | 1,326 | 7,224 | +35 / -37 |
| `custom.txt` | `ShieldIP_Custom` | 0 | 0 | +0 / -0 |

## Sources

Unique = entries in this source that no other source in the same category lists. Too broad = networks dropped for being wider than the source's limit.

| Source | Category | Weight | License | Status | Entries | Unique | Too broad |
|---|---|---:|---|---|---:|---:|---:|
| shadowwhisperer_threats | attackers | 2 | Unlicense | ok | 20,113 | 14,381 | 0 |
| ipsum_2plus | attackers | 1 | Unlicense | ok | 44,077 | 4,620 | 0 |
| ipsum_4plus | attackers | 1 | Unlicense | ok | 9,370 | 0 | 0 |
| romainmarcoux_inbound | attackers | 1 | MIT | ok | 131,072 | 89,547 | 0 |
| cps_collected | attackers | 1 | MIT | ok | 32,820 | 31,603 | 0 |
| threatfox | c2 | 2 | CC0-1.0 (data, abuse.ch) / BSD-3-Clause (mirror) | ok | 48,407 | 1,007 | 0 |
| cps_cobaltstrike | c2 | 2 | MIT | ok | 109 | 0 | 0 |
| romainmarcoux_outbound | c2 | 1 | MIT | ok | 131,072 | 83,673 | 0 |
| maltrail_scanners | scanners | 2 | MIT | ok | 22,974 | 11,824 | 269 |
| shadowwhisperer_scanners | scanners | 2 | Unlicense | ok | 70,854 | 59,730 | 0 |
| shadowwhisperer_probes | scanners | 1 | Unlicense | ok | 36,167 | 36,141 | 0 |
| tor_exits | tor | 2 | CC0-1.0 (Tor Project metrics data) | ok | 1,346 | 1,346 | 0 |
| shadowwhisperer_tunnels | proxies | 1 | Unlicense | ok | 13,141 | 13,141 | 0 |
| shadowwhisperer_dns | doh | 2 | Unlicense | ok | 183 | 140 | 0 |
| ut1_doh_resolved | doh | 1 | CC-BY-SA-4.0 | ok | 1,560 | 1,517 | 0 |

## Protected ranges

| Source | Status | Networks |
|---|---|---:|
| static | ok | 34 |
| static_resolvers | ok | 20 |
| github | ok | 194 |
| cloudflare | ok | 15 |
| fastly | ok | 21 |
| public_dns | ok | 183 |

## Safety filters (strict tier)

Entries that touched a filtered range. They are trimmed around it, or dropped when fully inside.

- Reserved and private ranges: 260
- Protected networks (CDNs, DNS resolvers, GitHub): 356
- Allowlisted: 2
