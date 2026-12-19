# Favoranu Shield: DNSBL lists for pfBlockerNG

Free, open DNS blocklists built by Favoranu Shield from openly licensed sources, with consensus scoring, tiers and categories. Pick one tier (Lite, Standard or Strict) and add category lists on top if you want them.

Updated 2026-12-19 12:34 UTC. Rebuilt automatically every 6 hours; do not edit this branch by hand.

**Copy-paste source definitions: [PFBLOCKERNG_SOURCES.md](PFBLOCKERNG_SOURCES.md)**

## Lists

| Header/Label | Entries | Source URL |
|---|---:|---|
| `Shield_Lite` | 484,900 | `https://raw.githubusercontent.com/favoranu/pfsense/dnsbl/lite.txt` |
| `Shield_Standard` | 655,303 | `https://raw.githubusercontent.com/favoranu/pfsense/dnsbl/standard.txt` |
| `Shield_Strict` | 3,407,177 | `https://raw.githubusercontent.com/favoranu/pfsense/dnsbl/strict.txt` |
| `Shield_Ads` | 186,305 | `https://raw.githubusercontent.com/favoranu/pfsense/dnsbl/ads.txt` |
| `Shield_Tracking` | 166,387 | `https://raw.githubusercontent.com/favoranu/pfsense/dnsbl/tracking.txt` |
| `Shield_Telemetry` | 861 | `https://raw.githubusercontent.com/favoranu/pfsense/dnsbl/telemetry.txt` |
| `Shield_Malware` | 2,616,665 | `https://raw.githubusercontent.com/favoranu/pfsense/dnsbl/malware.txt` |
| `Shield_Phishing` | 723,364 | `https://raw.githubusercontent.com/favoranu/pfsense/dnsbl/phishing.txt` |
| `Shield_Scam` | 157,734 | `https://raw.githubusercontent.com/favoranu/pfsense/dnsbl/scam.txt` |
| `Shield_Cryptojacking` | 11,954 | `https://raw.githubusercontent.com/favoranu/pfsense/dnsbl/cryptojacking.txt` |
| `Shield_Stalkerware` | 525 | `https://raw.githubusercontent.com/favoranu/pfsense/dnsbl/stalkerware.txt` |
| `Shield_Bypass` | 9,129 | `https://raw.githubusercontent.com/favoranu/pfsense/dnsbl/bypass.txt` |
| `Shield_DynDNS` | 1,679 | `https://raw.githubusercontent.com/favoranu/pfsense/dnsbl/dyndns.txt` |
| `Shield_Shorteners` | 4,557 | `https://raw.githubusercontent.com/favoranu/pfsense/dnsbl/shorteners.txt` |
| `Shield_Gambling` | 302,290 | `https://raw.githubusercontent.com/favoranu/pfsense/dnsbl/gambling.txt` |
| `Shield_Adult_1` | 1,234,786 | `https://raw.githubusercontent.com/favoranu/pfsense/dnsbl/adult_1.txt` |
| `Shield_Adult_2` | 1,233,792 | `https://raw.githubusercontent.com/favoranu/pfsense/dnsbl/adult_2.txt` |
| `Shield_Adult_3` | 1,234,883 | `https://raw.githubusercontent.com/favoranu/pfsense/dnsbl/adult_3.txt` |
| `Shield_Adult_4` | 1,236,066 | `https://raw.githubusercontent.com/favoranu/pfsense/dnsbl/adult_4.txt` |
| `Shield_Custom` | 0 | `https://raw.githubusercontent.com/favoranu/pfsense/dnsbl/custom.txt` |

## Set it up in pfBlockerNG

1. **Firewall > pfBlockerNG > DNSBL**: enable DNSBL, mode **Python**, and turn on **Wildcard Blocking (TLD)**.
2. **DNSBL Groups > Add**, Action `Unbound`.
3. Add source rows from the table above: Format `Auto`, State `ON`, Source = the URL, Header/Label = the label.
4. Update every 4 or 8 hours, save, then **Update > Force Reload: DNSBL**.

## More

- [STATS.md](STATS.md): list sizes, per-source health and safety filter counts
- [CHANGELOG.md](CHANGELOG.md): what was added and removed on each update
- [NOTICE.md](NOTICE.md): sources, their licenses and attribution
- How it's built, allowlists and the full documentation: https://github.com/favoranu/pfsense#readme

The lists are licensed under CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/).
