# pfsense

pfSense personal enhancements for protection.

## Free, auto-updating DNSBL feeds for pfBlockerNG

This repo turns [HaGeZi's DNS Blocklists](https://github.com/hagezi/dns-blocklists)
into pfBlockerNG-ready DNSBL feeds and keeps them updated with GitHub Actions.
Everything runs on free GitHub features: a public repo, scheduled Actions and
`raw.githubusercontent.com` links. No server, no API key and no cost.

**Copy-paste source definitions (URL + Header/Label): [PFBLOCKERNG_SOURCES.md](PFBLOCKERNG_SOURCES.md)**

### How it works

1. Every 6 hours, [`update-dnsbl.yml`](.github/workflows/update-dnsbl.yml) runs
   [`scripts/build_dnsbl.py`](scripts/build_dnsbl.py).
2. The script downloads each HaGeZi list in [`config/feeds.json`](config/feeds.json),
   using HaGeZi's `wildcard/*-onlydomains.txt` format (one domain per line, which
   pfBlockerNG reads with Format `Auto`).
3. Each download is checked before it is published: every line must be a domain,
   and the count must be within 5% of what HaGeZi states in the file. If a download
   is broken or truncated, the last good copy stays published, so pfBlockerNG never
   gets an empty list.
4. Domains in [`custom/allowlist.txt`](custom/allowlist.txt) are removed from every
   feed, and [`custom/blocklist.txt`](custom/blocklist.txt) is published as its own feed.
5. The result is pushed to the **`dnsbl` branch**. That branch is replaced on each
   run (one commit, no history), so the repo stays small. If no domain changed, nothing
   is pushed.

You can also run it by hand: **Actions > Update DNSBL feeds > Run workflow**.
Editing `custom/` or `config/feeds.json` on `main` triggers a rebuild right away.

### Set it up in pfBlockerNG

1. **Firewall > pfBlockerNG > DNSBL**: enable DNSBL. Python mode is recommended so
   that **Wildcard Blocking (TLD)** can block each listed domain's subdomains too,
   which is what HaGeZi's wildcard lists expect.
2. **Firewall > pfBlockerNG > DNSBL > DNSBL Groups > Add**. Give the group a name
   (for example `HaGeZi`), set Action to `Unbound`.
3. Under **DNSBL Source Definitions**, add one row per feed from
   [PFBLOCKERNG_SOURCES.md](PFBLOCKERNG_SOURCES.md): Format `Auto`, State `ON`,
   Source = the URL, Header/Label = the label.
4. Set **Update frequency** to every 4 or 8 hours (the feeds change every 6), save,
   then run **Firewall > pfBlockerNG > Update > Force Reload: DNSBL**.

A good starting set: `HaGeZi_Pro` + `HaGeZi_TIF` (or `HaGeZi_TIF_Medium` on a small
box), plus any add-ons you want. Use one Core list and one Threat Intelligence list
only; larger tiers already include the smaller ones. The full `HaGeZi_TIF` and
`HaGeZi_Gambling` lists have 700,000+ domains each, so check your firewall's memory.

### Adding or changing feeds

Add an entry to [`config/feeds.json`](config/feeds.json) with a `source` file name
from HaGeZi's [`wildcard/`](https://github.com/hagezi/dns-blocklists/tree/main/wildcard)
folder (use the `*-onlydomains.txt` files) and a `header`. Headers may contain only
letters, numbers and underscores, which is what pfBlockerNG accepts; the script
refuses anything else. Then regenerate the docs:

```sh
python3 scripts/build_dnsbl.py --docs-only
```

### Credits and license

The block lists are made by [HaGeZi](https://github.com/hagezi/dns-blocklists) and
are licensed under the **GNU GPL v3.0**. The published `dnsbl` branch carries
HaGeZi's GPL-3.0 `LICENSE` and a `NOTICE.md`, and every feed file keeps a header
naming its source and upstream version. If a list blocks something it should not,
please report it to HaGeZi
([issues](https://github.com/hagezi/dns-blocklists/issues)) and add it to
`custom/allowlist.txt` here in the meantime.

The scripts and workflow in this repo are under the MIT license in [`LICENSE`](LICENSE).
