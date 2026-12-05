import json
import os
import subprocess
import sys
import tempfile
import unittest

TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, TOOLS)

import scope_guard as sg

PROG = {
    "name": "T",
    "handle": "t",
    "in_scope": ["*.example.com", "example.com", "203.0.113.0/24", "https://api.example.com/*"],
    "out_of_scope": ["status.example.com", "203.0.113.200"],
    "rate_limit": {"concurrency": 4, "requests_per_second": 5},
    "policy": {"automated_scanning": "limited", "dos": False},
}


class TestNormalize(unittest.TestCase):
    def test_url(self):
        self.assertEqual(sg.normalize("https://api.example.com/v1/users?x=1"), ("host", "api.example.com"))

    def test_host_port(self):
        self.assertEqual(sg.normalize("App.Example.com:8443"), ("host", "app.example.com"))

    def test_ipv4_port(self):
        self.assertEqual(sg.normalize("203.0.113.5:443"), ("ip", "203.0.113.5"))

    def test_ipv6_bracket(self):
        self.assertEqual(sg.normalize("[::1]:8080"), ("ip", "::1"))

    def test_userinfo(self):
        self.assertEqual(sg.normalize("http://user:pw@host.example.com/"), ("host", "host.example.com"))

    def test_empty(self):
        self.assertEqual(sg.normalize(""), (None, None))


class TestRuleHost(unittest.TestCase):
    def test_wildcard(self):
        self.assertEqual(sg.rule_host("*.example.com"), ("host", "*.example.com"))

    def test_cidr(self):
        kind, val = sg.rule_host("203.0.113.0/24")
        self.assertEqual(kind, "cidr")
        self.assertEqual(str(val), "203.0.113.0/24")

    def test_url_rule(self):
        self.assertEqual(sg.rule_host("https://api.example.com/*"), ("host", "api.example.com"))

    def test_rejects_specific_path_rule(self):
        self.assertEqual(sg.rule_host("https://docs.example.invalid/manual"), (None, None))

    def test_invalid(self):
        self.assertEqual(sg.rule_host(""), (None, None))


class TestMatch(unittest.TestCase):
    def test_wildcard_does_not_match_apex(self):
        self.assertFalse(sg.match_one("host", "example.com", "*.example.com"))

    def test_wildcard_matches_child(self):
        self.assertTrue(sg.match_one("host", "a.b.example.com", "*.example.com"))

    def test_exact(self):
        self.assertTrue(sg.match_one("host", "example.com", "example.com"))

    def test_suffix_style(self):
        self.assertTrue(sg.match_one("host", "x.example.com", ".example.com"))

    def test_cidr_hit(self):
        self.assertTrue(sg.match_one("ip", "203.0.113.5", "203.0.113.0/24"))

    def test_cidr_miss(self):
        self.assertFalse(sg.match_one("ip", "198.51.100.5", "203.0.113.0/24"))

    def test_ip_not_matching_host_rule(self):
        self.assertFalse(sg.match_one("ip", "203.0.113.5", "example.com"))


class TestEvaluate(unittest.TestCase):
    def test_in(self):
        self.assertEqual(sg.evaluate(PROG, "https://app.example.com/x")["status"], "in")

    def test_out_priority(self):
        self.assertEqual(sg.evaluate(PROG, "status.example.com")["status"], "out")

    def test_conflict_flagged(self):
        r = sg.evaluate(PROG, "203.0.113.200")
        self.assertEqual(r["status"], "out")
        self.assertEqual(r["conflict_rule"], "203.0.113.0/24")

    def test_default_deny(self):
        r = sg.evaluate(PROG, "evil.test")
        self.assertEqual(r["status"], "out")
        self.assertIsNone(r.get("matched"))

    def test_empty_target_error(self):
        self.assertEqual(sg.evaluate(PROG, "")["status"], "error")

    def test_invalid_path_rules_are_reported_by_section(self):
        for section in ("in_scope", "out_of_scope"):
            with self.subTest(section=section):
                prog = {**PROG, section: ["https://docs.example.invalid/manual"]}
                result = sg.evaluate(prog, "unrelated.example.invalid")
                self.assertEqual(result["status"], "error")
                self.assertIn(f"{section}[1]", result["reason"])


class TestFindPrograms(unittest.TestCase):
    def setUp(self):
        self.data = {"programs": [PROG, {"name": "Other", "handle": "other", "in_scope": [], "out_of_scope": []}]}

    def test_all(self):
        self.assertEqual(len(sg.find_programs(self.data, None)), 2)

    def test_substring(self):
        self.assertEqual(len(sg.find_programs(self.data, "oth")), 1)

    def test_handle_exact(self):
        self.assertEqual(sg.find_programs(self.data, "T")[0]["handle"], "t")


class TestCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
        json.dump({"programs": [PROG]}, self.tmp)
        self.tmp.close()

    def tearDown(self):
        os.unlink(self.tmp.name)

    def run_cli(self, *args, stdin=None):
        return subprocess.run(
            [sys.executable, os.path.join(TOOLS, "scope_guard.py"), "--scope", self.tmp.name, *args],
            input=stdin, capture_output=True, text=True, encoding="utf-8",
        )

    def add_program_with_path_rule(self):
        restricted = {
            "name": "Restricted",
            "handle": "restricted",
            "in_scope": ["https://docs.example.invalid/manual"],
        }
        with open(self.tmp.name, "w", encoding="utf-8") as scope_file:
            json.dump({"programs": [PROG, restricted]}, scope_file)

    def test_check_in_exit_zero(self):
        r = self.run_cli("check", "https://a.example.com")
        self.assertEqual(r.returncode, 0)
        self.assertIn("[IN ]", r.stdout)

    def test_check_out_exit_two(self):
        r = self.run_cli("check", "https://status.example.com")
        self.assertEqual(r.returncode, 2)
        self.assertIn("[OUT]", r.stdout)

    def test_filter(self):
        r = self.run_cli("filter", stdin="a.example.com\nstatus.example.com\nevil.test\n")
        self.assertEqual([l for l in r.stdout.splitlines() if l], ["a.example.com"])

    def test_json_output(self):
        r = self.run_cli("check", "a.example.com", "--json")
        self.assertEqual(json.loads(r.stdout)["status"], "in")

    def test_check_reports_invalid_program_configuration(self):
        self.add_program_with_path_rule()
        for options in ((), ("--json",)):
            with self.subTest(options=options):
                r = self.run_cli("check", "unrelated.example.invalid", "--program", "restricted", *options)
                self.assertEqual(r.returncode, 1)
                if options:
                    report = json.loads(r.stdout)
                    self.assertEqual(report["status"], "error")
                    self.assertIn("in_scope[1]", report["all"][0]["reason"])
                else:
                    self.assertIn("in_scope[1]", r.stderr)

    def test_filter_rejects_invalid_program_configuration(self):
        self.add_program_with_path_rule()
        r = self.run_cli("filter", "--program", "restricted", stdin="")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(r.stdout, "")
        self.assertIn("in_scope[1]", r.stderr)

    def test_valid_program_remains_usable_alongside_invalid_program(self):
        self.add_program_with_path_rule()
        r = self.run_cli("filter", stdin="a.example.com\n")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.splitlines(), ["a.example.com"])
        self.assertIn("in_scope[1]", r.stderr)


if __name__ == "__main__":
    unittest.main()
