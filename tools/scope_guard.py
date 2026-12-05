#!/usr/bin/env python3
from __future__ import annotations

import argparse
import fnmatch
import ipaddress
import json
import os
import re
import sys

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SCOPE = os.path.join(HERE, "scope.json")
SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://")
CIDR_RE = re.compile(r"^[0-9a-fA-F:.]+/\d+$")


def load_scope(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data.get("programs"), list):
        raise ValueError("scope.json: programs must be a list")
    return data


def normalize(target: str):
    if not target or not target.strip().strip("\"'"):
        return None, None
    t = SCHEME_RE.sub("", target.strip().strip("\"'"))
    t = t.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in t:
        t = t.rsplit("@", 1)[1]
    t = t.lower().rstrip(".")
    if t.startswith("["):
        try:
            return "ip", str(ipaddress.ip_address(t[1:].split("]", 1)[0]))
        except ValueError:
            return "host", t
    if t.count(":") == 1:
        host, _, port = t.partition(":")
        if port.isdigit():
            t = host
    try:
        return "ip", str(ipaddress.ip_address(t))
    except ValueError:
        return "host", t


def has_unsupported_path(rule: str) -> bool:
    text = (rule or "").strip()
    if text.startswith("#") or CIDR_RE.fullmatch(text):
        return False
    _, _, path = SCHEME_RE.sub("", text).partition("/")
    return path not in ("", "*")


def rule_host(rule: str):
    r = (rule or "").strip()
    if not r or r.startswith("#") or has_unsupported_path(r):
        return None, None
    r = SCHEME_RE.sub("", r)
    if not CIDR_RE.match(r):
        r = r.split("/", 1)[0]
    r = r.lower().rstrip(".")
    try:
        return "cidr", ipaddress.ip_network(r, strict=False)
    except ValueError:
        pass
    try:
        return "ip", str(ipaddress.ip_address(r))
    except ValueError:
        pass
    return "host", r


def match_one(kind: str, value: str, rule: str) -> bool:
    rkind, rval = rule_host(rule)
    if rkind is None:
        return False
    if kind == "ip":
        ip = ipaddress.ip_address(value)
        if rkind == "cidr":
            return ip in rval
        if rkind == "ip":
            return str(ip) == rval
        return False
    if rkind != "host":
        return False
    pattern = rval
    if pattern.startswith("*."):
        base = pattern[2:]
        return value != base and value.endswith("." + base)
    if pattern.startswith("*"):
        return fnmatch.fnmatch(value, pattern)
    if pattern.startswith("."):
        return value == pattern[1:] or value.endswith(pattern)
    return value == pattern


def scope_config_error(prog: dict) -> str | None:
    for section in ("in_scope", "out_of_scope"):
        for index, rule in enumerate(prog.get(section) or [], start=1):
            if has_unsupported_path(rule):
                name = prog.get("name") or prog.get("handle") or "unnamed program"
                return f"{name}: {section}[{index}] has an unsupported path restriction"
    return None


def evaluate(prog: dict, target: str) -> dict:
    kind, value = normalize(target)
    if kind is None:
        return {"target": target, "status": "error", "reason": "empty target"}
    if error := scope_config_error(prog):
        return {"target": target, "status": "error", "reason": error}
    out_hit = next((r for r in prog.get("out_of_scope") or [] if match_one(kind, value, r)), None)
    in_hit = next((r for r in prog.get("in_scope") or [] if match_one(kind, value, r)), None)
    if out_hit:
        return {
            "target": target, "normalized": value, "status": "out",
            "program": prog.get("name"), "matched": out_hit, "scope": "out_of_scope",
            "conflict_rule": in_hit,
            "reason": "out_of_scope overrides in_scope" if in_hit else "excluded by out_of_scope",
        }
    if in_hit:
        return {
            "target": target, "normalized": value, "status": "in",
            "program": prog.get("name"), "matched": in_hit, "scope": "in_scope",
            "rate_limit": prog.get("rate_limit"), "policy": prog.get("policy"),
        }
    return {"target": target, "normalized": value, "status": "out", "reason": "no in_scope rule matched"}


def find_programs(data: dict, only: str | None) -> list:
    progs = data.get("programs") or []
    if only is None:
        return progs
    key = only.strip().lower()
    return [p for p in progs
            if key in (p.get("name") or "").lower() or key == (p.get("handle") or "").lower()]


def cmd_check(args, data) -> int:
    progs = find_programs(data, args.program)
    if not progs:
        sys.stderr.write("[!] no matching program in scope.json\n")
        return 1
    results = [evaluate(p, args.target) for p in progs]
    hits = [r for r in results if r["status"] == "in"]
    errors = [r for r in results if r["status"] == "error"]
    status = "in" if hits else "error" if errors else "out"
    if args.json:
        print(json.dumps({"target": args.target, "status": status,
                          "hits": hits, "all": results}, ensure_ascii=False, indent=2))
        return {"in": 0, "error": 1, "out": 2}[status]
    for error in errors:
        sys.stderr.write(f"[!] {error['reason']}\n")
    if status == "error":
        return 1
    if hits:
        for h in hits:
            rl = h.get("rate_limit") or {}
            print(f"[IN ] {h['normalized']}")
            print(f"      program : {h['program']}")
            print(f"      rule    : in_scope -> {h['matched']}")
            print(f"      limit   : -c {rl.get('concurrency', '?')}  -rl {rl.get('requests_per_second', '?')} req/s")
            pol = h.get("policy") or {}
            if str(pol.get("automated_scanning", "")).lower() in ("no", "false", "none"):
                print("      [!] automated scanning forbidden")
            elif str(pol.get("automated_scanning", "")).lower() == "limited":
                print("      [!] automated scanning limited")
            if pol.get("dos") is False:
                print("      [!] no DoS / load testing")
            if pol.get("cloud_metadata") is False:
                print("      [!] no 169.254.169.254")
        return 0
    r = results[0]
    print(f"[OUT] {r.get('normalized') or args.target}")
    if r.get("matched"):
        print(f"      rule    : {r['scope']} -> {r['matched']}")
    print(f"      reason  : {r.get('reason')}")
    return 2


def cmd_list(args, data) -> int:
    g = data.get("global_rules") or {}
    print(f"global: -c {g.get('max_concurrency', '?')}  -rl {g.get('max_requests_per_second', '?')} req/s")
    for p in data.get("programs") or []:
        rl = p.get("rate_limit") or {}
        print(f"\n== {p.get('name')}  [{p.get('platform', '?')}]")
        if p.get("url"):
            print(f"   url     : {p['url']}")
        print(f"   in      : {', '.join(p.get('in_scope') or []) or '-'}")
        print(f"   out     : {', '.join(p.get('out_of_scope') or []) or '-'}")
        print(f"   limit   : -c {rl.get('concurrency', '?')}  -rl {rl.get('requests_per_second', '?')} req/s")
        if p.get("notes"):
            print(f"   notes   : {p['notes']}")
    return 0


def cmd_filter(args, data) -> int:
    progs = find_programs(data, args.program)
    if not progs:
        sys.stderr.write("[!] no matching program\n")
        return 1
    valid_progs = []
    for prog in progs:
        if error := scope_config_error(prog):
            sys.stderr.write(f"[!] {error}\n")
        else:
            valid_progs.append(prog)
    if not valid_progs:
        return 1
    n_in = n_out = 0
    for line in sys.stdin:
        t = line.strip()
        if not t or t.startswith("#"):
            continue
        if any(evaluate(p, t)["status"] == "in" for p in valid_progs):
            print(t)
            n_in += 1
        else:
            n_out += 1
    sys.stderr.write(f"[scope_guard] in={n_in} out={n_out}\n")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(prog="scope_guard")
    ap.add_argument("--scope", default=DEFAULT_SCOPE)
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("check")
    p.add_argument("target")
    p.add_argument("--program", default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_check)
    p = sub.add_parser("list")
    p.set_defaults(func=cmd_list)
    p = sub.add_parser("filter")
    p.add_argument("--program", default=None)
    p.set_defaults(func=cmd_filter)
    args = ap.parse_args()
    if not getattr(args, "func", None):
        ap.print_help()
        return 1
    data = load_scope(args.scope)
    return args.func(args, data)


if __name__ == "__main__":
    sys.exit(main())
