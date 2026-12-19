# Favoranu Shield IPv4 stats

Updated 2026-12-19 12:50 UTC.

## Lists

| List | Header/Label | Entries | Addresses | Change this run |
|---|---|---:|---:|---|
| `lite.txt` | `ShieldIP_Lite` | 52,086 | 57,883 | +124 / -291 |
| `standard.txt` | `ShieldIP_Standard` | 84,891 | 100,166 | +529 / -1,132 |
| `strict.txt` | `ShieldIP_Strict` | 240,689 | 559,741 | +3,054 / -5,584 |
| `attackers.txt` | `ShieldIP_Attackers` | 109,499 | 180,151 | +3,125 / -6,134 |
| `c2.txt` | `ShieldIP_C2` | 114,845 | 124,595 | +399 / -103 |
| `scanners.txt` | `ShieldIP_Scanners` | 49,030 | 311,720 | +41 / -3 |
| `tor.txt` | `ShieldIP_Tor` | 744 | 1,351 | +1 / -0 |
| `proxies.txt` | `ShieldIP_Proxies` | 1,192 | 13,137 | +0 / -0 |
| `doh.txt` | `ShieldIP_DoH` | 1,340 | 7,243 | +53 / -60 |
| `custom.txt` | `ShieldIP_Custom` | 0 | 0 | +0 / -0 |

## Sources

Unique = entries in this source that no other source in the same category lists. Too broad = networks dropped for being wider than the source's limit.

| Source | Category | Weight | License | Status | Entries | Unique | Too broad |
|---|---|---:|---|---|---:|---:|---:|
| shadowwhisperer_threats | attackers | 2 | Unlicense | ok | 19,114 | 13,452 | 0 |
| ipsum_2plus | attackers | 1 | Unlicense | ok | 44,202 | 3,936 | 0 |
| ipsum_4plus | attackers | 1 | Unlicense | ok | 10,213 | 0 | 0 |
| romainmarcoux_inbound | attackers | 1 | MIT | ok | 131,072 | 88,464 | 0 |
| cps_collected | attackers | 1 | MIT | ok | 32,802 | 31,581 | 0 |
| threatfox | c2 | 2 | CC0-1.0 (data, abuse.ch) / BSD-3-Clause (mirror) | ok | 43,987 | 44 | 0 |
| cps_cobaltstrike | c2 | 2 | MIT | ok | 93 | 0 | 0 |
| romainmarcoux_outbound | c2 | 1 | MIT | ok | 124,557 | 80,614 | 0 |
| maltrail_scanners | scanners | 2 | MIT | ok | 17,676 | 10,920 | 269 |
| shadowwhisperer_scanners | scanners | 2 | Unlicense | ok | 70,710 | 63,954 | 0 |
| shadowwhisperer_probes | scanners | 1 | Unlicense | ok | 36,174 | 36,174 | 0 |
| tor_exits | tor | 2 | CC0-1.0 (Tor Project metrics data) | ok | 1,351 | 1,351 | 0 |
| shadowwhisperer_tunnels | proxies | 1 | Unlicense | ok | 13,141 | 13,141 | 0 |
| shadowwhisperer_dns | doh | 2 | Unlicense | ok | 183 | 140 | 0 |
| ut1_doh_resolved | doh | 1 | CC-BY-SA-4.0 | ok | 1,549 | 1,506 | 0 |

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
- Protected networks (CDNs, DNS resolvers, GitHub): 358
- Allowlisted: 0
