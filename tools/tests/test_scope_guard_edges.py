import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import scope_guard as sg


def prog(**kw):
    base = {"name": "t", "handle": "t", "in_scope": [], "out_of_scope": []}
    base.update(kw)
    return base


class NormalizeTest(unittest.TestCase):
    def test_userinfo_is_dropped(self):
        kind, value = sg.normalize("https://target.com@evil.com/x")
        self.assertEqual((kind, value), ("host", "evil.com"))

    def test_fragment_before_userinfo(self):
        kind, value = sg.normalize("https://evil.com#@target.com")
        self.assertEqual((kind, value), ("host", "evil.com"))

    def test_query_before_userinfo(self):
        kind, value = sg.normalize("https://target.com?x=@evil.com")
        self.assertEqual((kind, value), ("host", "target.com"))

    def test_port_is_stripped(self):
        self.assertEqual(sg.normalize("https://target.com:8443/a"), ("host", "target.com"))

    def test_bracketed_ipv6_with_port(self):
        self.assertEqual(sg.normalize("https://[2001:db8::1]:443/"), ("ip", "2001:db8::1"))

    def test_trailing_dot_and_case(self):
        self.assertEqual(sg.normalize("HTTPS://Target.COM./"), ("host", "target.com"))

    def test_protocol_relative_does_not_match(self):
        kind, value = sg.normalize("//target.com")
        self.assertEqual(kind, "host")
        self.assertEqual(value, "")

    def test_empty(self):
        self.assertEqual(sg.normalize("   "), (None, None))


class MatchTest(unittest.TestCase):
    def test_wildcard_excludes_apex(self):
        p = prog(in_scope=["*.example.com"])
        self.assertEqual(sg.evaluate(p, "a.example.com")["status"], "in")
        self.assertEqual(sg.evaluate(p, "example.com")["status"], "out")

    def test_wildcard_does_not_match_suffix_trick(self):
        p = prog(in_scope=["*.example.com"])
        self.assertEqual(sg.evaluate(p, "a.example.com.evil.test")["status"], "out")

    def test_wildcard_does_not_match_embedded_label(self):
        p = prog(in_scope=["*.example.com"])
        self.assertEqual(sg.evaluate(p, "notevil.example.com.attacker.test")["status"], "out")

    def test_suffix_rule_matches_any_prefix(self):
        p = prog(in_scope=["*example.com"])
        self.assertEqual(sg.evaluate(p, "notexample.com")["status"], "in")

    def test_host_slash_star_is_full_host(self):
        p = prog(in_scope=["example.com/*"])
        self.assertEqual(sg.evaluate(p, "example.com")["status"], "in")

    def test_cidr_membership(self):
        p = prog(in_scope=["10.0.0.0/8"])
        self.assertEqual(sg.evaluate(p, "10.1.2.3")["status"], "in")
        self.assertEqual(sg.evaluate(p, "11.1.2.3")["status"], "out")

    def test_out_overrides_in(self):
        p = prog(in_scope=["*.example.com"], out_of_scope=["admin.example.com"])
        r = sg.evaluate(p, "admin.example.com")
        self.assertEqual(r["status"], "out")
        self.assertEqual(r["conflict_rule"], "*.example.com")

    def test_path_rule_is_config_error(self):
        p = prog(in_scope=["https://example.com/admin"])
        r = sg.evaluate(p, "example.com")
        self.assertEqual(r["status"], "error")

    def test_ip_target_does_not_match_host_rule(self):
        p = prog(in_scope=["example.com"])
        self.assertEqual(sg.evaluate(p, "93.184.216.34")["status"], "out")

    def test_empty_rule_ignored(self):
        p = prog(in_scope=["", None])
        self.assertEqual(sg.evaluate(p, "example.com")["status"], "out")


class CliTest(unittest.TestCase):
    def _write(self, data):
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
        self.addCleanup(os.remove, path)
        return path

    def test_exit_codes(self):
        path = self._write({"programs": [
            {"name": "p", "handle": "p", "in_scope": ["*.example.com"], "out_of_scope": ["bad.example.com"]},
        ]})
        data = sg.load_scope(path)
        p = sg.find_programs(data, "p")[0]
        self.assertEqual(sg.evaluate(p, "a.example.com")["status"], "in")
        self.assertEqual(sg.evaluate(p, "bad.example.com")["status"], "out")
        self.assertEqual(sg.evaluate(p, "other.test")["status"], "out")


if __name__ == "__main__":
    unittest.main()
