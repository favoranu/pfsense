"""Offline tests for scripts/build_ipv4.py. Run: python3 -m unittest discover tests"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import build_ipv4 as b  # noqa: E402


def iv(*entries):
    return b.merge(b.to_interval(e) for e in entries)


class Parse(unittest.TestCase):
    def test_formats(self):
        text = ("# comment\n1.2.3.4\n5.6.7.8\t11\n9.9.9.9 # resolver\n10.1.2.3:443\n"
                "198.51.100.77/24\n203.0.113.9/32\n2001:db8::1\nexample.com\n<html>\n; c\n")
        entries, broad = b.parse(text)
        self.assertEqual(entries, {"1.2.3.4", "5.6.7.8", "9.9.9.9", "10.1.2.3",
                                   "198.51.100.0/24", "203.0.113.9"})
        self.assertEqual(broad, 0)

    def test_too_broad(self):
        entries, broad = b.parse("8.0.0.0/8\n100.0.0.0/16\n1.2.3.0/24\n")
        self.assertEqual(entries, {"1.2.3.0/24"})
        self.assertEqual(broad, 2)
        self.assertEqual(b.parse("100.0.0.0/16\n", 16)[0], {"100.0.0.0/16"})

    def test_protected_formats(self):
        meta = json.dumps({"web": ["140.82.112.0/20", "2a0a:a440::/29"], "api": ["192.30.252.0/22"], "x": ["1.1.1.1"]})
        self.assertEqual(b.parse_protected(meta, "github_meta", ["web", "api"]),
                         {"140.82.112.0/20", "192.30.252.0/22"})
        fastly = json.dumps({"addresses": ["151.101.0.0/16"], "ipv6_addresses": ["2a04:4e40::/32"]})
        self.assertEqual(b.parse_protected(fastly, "fastly_json"), {"151.101.0.0/16"})


class Intervals(unittest.TestCase):
    def test_merge_and_cidrs(self):
        merged = iv("1.2.3.0", "1.2.3.1", "1.2.3.2/31", "1.2.3.4", "9.9.9.9")
        self.assertEqual(b.to_cidrs(merged), ["1.2.3.0/30", "1.2.3.4", "9.9.9.9"])

    def test_subtract_trims_around_protected(self):
        result = b.subtract(iv("1.1.0.0/23"), iv("1.1.1.0/24"))
        self.assertEqual(b.to_cidrs(result), ["1.1.0.0/24"])
        result = b.subtract(iv("5.5.5.0/24"), iv("5.5.5.128/25", "5.5.5.0"))
        self.assertEqual(b.to_cidrs(result), ["5.5.5.1", "5.5.5.2/31", "5.5.5.4/30", "5.5.5.8/29",
                                              "5.5.5.16/28", "5.5.5.32/27", "5.5.5.64/26"])

    def test_reserved_never_published(self):
        reserved = b.merge(b.to_interval(r) for r in b.RESERVED)
        result = b.subtract(iv("10.0.0.1", "192.168.1.1", "100.64.0.5", "224.0.0.1", "8.8.4.4"), reserved)
        self.assertEqual(b.to_cidrs(result), ["8.8.4.4"])

    def test_overlaps(self):
        s = b.IntervalSet(iv("1.1.1.0/24", "8.8.8.8"))
        self.assertTrue(s.overlaps(*b.to_interval("1.1.0.0/23")))
        self.assertTrue(s.overlaps(*b.to_interval("8.8.8.8")))
        self.assertFalse(s.overlaps(*b.to_interval("8.8.8.9")))


class Config(unittest.TestCase):
    def test_config_valid(self):
        b.check_config(json.loads(b.CONFIG.read_text()))

    def test_protected_file_parses(self):
        entries = [e for e in (b.normalize(x) for x in b.read_list(b.PROTECTED)) if e]
        self.assertIn("172.64.0.0/13", entries)
        self.assertNotIn("1.1.1.0/24", entries)
        self.assertEqual(len(entries), len(b.read_list(b.PROTECTED)))

    def test_resolvers_file_parses(self):
        entries = [e for e in (b.normalize(x) for x in b.read_list(b.RESOLVERS)) if e]
        self.assertIn("1.1.1.0/24", entries)
        self.assertIn("8.8.8.0/24", entries)
        self.assertEqual(len(entries), len(b.read_list(b.RESOLVERS)))

    def test_resolvers_category_not_in_tiers(self):
        cfg = json.loads(b.CONFIG.read_text())
        doh = [c for c, v in cfg["categories"].items() if v.get("resolvers")]
        self.assertEqual(doh, ["doh"])
        bad = json.loads(b.CONFIG.read_text())
        bad["tiers"]["lite"]["rules"]["doh"] = 1
        with self.assertRaises(SystemExit):
            b.check_config(bad)

    def test_unknown_source_format(self):
        bad = json.loads(b.CONFIG.read_text())
        bad["sources"][0]["format"] = "csv"
        with self.assertRaises(SystemExit):
            b.check_config(bad)


class Resolve(unittest.TestCase):
    def test_split_hosts(self):
        text = ("# DoH servers\ndns.example.com\n*.doh.example.net\n1.1.1.1\n10.0.0.0/8\n"
                "0.0.0.0 tracker.example.org\nnot a host!\nlocalhost\nDNS.Example.com.\n")
        entries, names = b.split_hosts(text)
        self.assertEqual(entries, {"1.1.1.1"})
        self.assertEqual(names, {"dns.example.com", "doh.example.net", "tracker.example.org"})

    def test_resolve_uses_lookup(self):
        fake = {"dns.example.com": {"203.0.113.5", "203.0.113.6"}, "gone.example.com": set(),
                "bad.example.com": {"not-an-ip"}}
        got = b.resolve("dns.example.com\ngone.example.com\nbad.example.com\n9.9.9.9\n",
                        lookup=lambda n: fake.get(n, set()))
        self.assertEqual(got, {"203.0.113.5", "203.0.113.6", "9.9.9.9"})


if __name__ == "__main__":
    unittest.main()
