# Favoranu Shield IPv4 stats

Updated 2027-01-02 07:16 UTC.

## Lists

| List | Header/Label | Entries | Addresses | Change this run |
|---|---|---:|---:|---|
| `lite.txt` | `ShieldIP_Lite` | 58,661 | 65,917 | +2,632 / -2,080 |
| `standard.txt` | `ShieldIP_Standard` | 91,832 | 108,711 | +6,360 / -5,600 |
| `strict.txt` | `ShieldIP_Strict` | 249,600 | 561,197 | +7,554 / -8,546 |
| `attackers.txt` | `ShieldIP_Attackers` | 123,173 | 184,390 | +4,670 / -4,331 |
| `c2.txt` | `ShieldIP_C2` | 121,006 | 132,087 | +10,013 / -10,602 |
| `scanners.txt` | `ShieldIP_Scanners` | 49,297 | 313,192 | +30 / -22 |
| `tor.txt` | `ShieldIP_Tor` | 738 | 1,346 | +2 / -3 |
| `proxies.txt` | `ShieldIP_Proxies` | 1,192 | 13,137 | +0 / -0 |
| `doh.txt` | `ShieldIP_DoH` | 1,319 | 7,217 | +32 / -33 |
| `custom.txt` | `ShieldIP_Custom` | 0 | 0 | +0 / -0 |

## Sources

Unique = entries in this source that no other source in the same category lists. Too broad = networks dropped for being wider than the source's limit.

| Source | Category | Weight | License | Status | Entries | Unique | Too broad |
|---|---|---:|---|---|---:|---:|---:|
| shadowwhisperer_threats | attackers | 2 | Unlicense | ok | 21,487 | 15,951 | 0 |
| ipsum_2plus | attackers | 1 | Unlicense | ok | 44,863 | 5,632 | 0 |
| ipsum_4plus | attackers | 1 | Unlicense | ok | 10,899 | 0 | 0 |
| romainmarcoux_inbound | attackers | 1 | MIT | ok | 131,072 | 90,048 | 0 |
| cps_collected | attackers | 1 | MIT | ok | 32,820 | 31,587 | 0 |
| threatfox | c2 | 2 | CC0-1.0 (data, abuse.ch) / BSD-3-Clause (mirror) | ok | 51,535 | 1,021 | 0 |
| cps_cobaltstrike | c2 | 2 | MIT | ok | 118 | 0 | 0 |
| romainmarcoux_outbound | c2 | 1 | MIT | ok | 131,072 | 80,559 | 0 |
| maltrail_scanners | scanners | 2 | MIT | ok | 22,974 | 11,810 | 269 |
| shadowwhisperer_scanners | scanners | 2 | Unlicense | ok | 70,917 | 59,785 | 0 |
| shadowwhisperer_probes | scanners | 1 | Unlicense | ok | 36,251 | 36,219 | 0 |
| tor_exits | tor | 2 | CC0-1.0 (Tor Project metrics data) | ok | 1,346 | 1,346 | 0 |
| shadowwhisperer_tunnels | proxies | 1 | Unlicense | ok | 13,141 | 13,141 | 0 |
| shadowwhisperer_dns | doh | 2 | Unlicense | ok | 183 | 140 | 0 |
| ut1_doh_resolved | doh | 1 | CC-BY-SA-4.0 | ok | 1,551 | 1,508 | 0 |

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

- Reserved and private ranges: 261
- Protected networks (CDNs, DNS resolvers, GitHub): 358
- Allowlisted: 2
