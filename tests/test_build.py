"""Offline tests for scripts/build_dnsbl.py. Run: python3 -m unittest discover tests"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import build_dnsbl as b  # noqa: E402


class Parse(unittest.TestCase):
    def test_hosts(self):
        text = "127.0.0.1 localhost\n0.0.0.0 Ads.Example.com # c\n0.0.0.0 a.com b.net\n192.168.1.1 router.lan\n"
        self.assertEqual(b.parse(text, "hosts"), {"ads.example.com", "a.com", "b.net"})

    def test_domains(self):
        text = "# c\n.lead.example.org\n*.wild.example.net\nplain.example.com extra\n0.0.0.0 h.example.com\n"
        self.assertEqual(b.parse(text, "domains"),
                         {"lead.example.org", "wild.example.net", "plain.example.com", "h.example.com"})

    def test_adblock(self):
        text = ("! c\n||ads.example.com^\n||t.example.com^$third-party\n||x.example.com^$script\n"
                "@@||ok.example.com^\n||path.example.com/ad^\n||*.example.com^\n")
        self.assertEqual(b.parse(text, "adblock"), {"ads.example.com", "t.example.com"})

    def test_rejects_ips_and_junk(self):
        self.assertEqual(b.parse("1.2.3.4\n1.2.3.44\n<html>\nlocalhost\n", "domains"), set())

    def test_idn(self):
        self.assertEqual(b.normalize("bücher.de"), "xn--bcher-kva.de")


class Filters(unittest.TestCase):
    def test_compress(self):
        self.assertEqual(b.compress({"example.com", "a.example.com", "b.a.example.com", "other.net"}),
                         ["example.com", "other.net"])

    def test_public_suffix(self):
        psl = b.PublicSuffixes("// c\ncom\nco.uk\n*.ck\n!www.ck\ngithub.io\n")
        self.assertTrue(psl.is_suffix("co.uk"))
        self.assertTrue(psl.is_suffix("github.io"))
        self.assertTrue(psl.is_suffix("foo.ck"))
        self.assertFalse(psl.is_suffix("www.ck"))
        self.assertFalse(psl.is_suffix("user.github.io"))


class Config(unittest.TestCase):
    def test_config_valid(self):
        import json
        b.check_config(json.loads(b.CONFIG.read_text()))


if __name__ == "__main__":
    unittest.main()
