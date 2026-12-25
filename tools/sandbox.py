#!/usr/bin/env python3
"""Loopback-only Docker sandbox lifecycle CLI for local security verification.

Pure stdlib wrapper around `docker` and `docker compose`.

Hard safety rails:
  - Published ports are ALWAYS bound strictly to 127.0.0.1.
  - Every container carries `sec-research-sandbox=true` and `sec-research-template=<tpl>`.
  - Default resource cap: --memory 4g --cpus 2.
  - Compose files with non-loopback `ports:` bindings or `network_mode: host` are rejected.
  - `exec` and `down` refuse to touch containers lacking `sec-research-sandbox=true`.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path


SANDBOX_LABEL = "sec-research-sandbox"
TEMPLATE_LABEL = "sec-research-template"
NAME_LABEL = "sec-research-name"
PROJECT_LABEL = "com.docker.compose.project"
CONTAINER_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")
MEMORY_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?[bkmgBKMG]?$")
TEMPLATES = ("clickhouse", "postgres", "kafka", "compose")
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
DEFAULT_PORTS = {
    "clickhouse": 18123,
    "postgres": 15432,
    "kafka": 19092,
}


def fail(message: str, code: int = 2) -> int:
    print(f"sandbox.py: {message}", file=sys.stderr)
    return code


def run_cmd(cmd: list[str], timeout: float | None = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )


def ensure_docker() -> None:
    if not shutil.which("docker"):
        raise RuntimeError(
            "docker CLI not found; install docker or use native services via "
            "`bash tools/bootstrap_remote.sh --stack services`"
        )
    p = run_cmd(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=10)
    if p.returncode != 0:
        detail = (p.stderr or p.stdout).strip().splitlines()
        msg = detail[0] if detail else "daemon unreachable"
        raise RuntimeError(
            f"docker daemon unavailable ({msg}); use native services via "
            "`bash tools/bootstrap_remote.sh --stack services`"
        )


def validate_name(name: str) -> str:
    if not name or len(name) > 128 or ".." in name or not CONTAINER_NAME_RE.fullmatch(name):
        raise ValueError(
            "container name must match ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ (no '..', <=128 chars)"
        )
    return name


def compose_project_name(name: str) -> str:
    raw = name if name.startswith("sec-sb-") else f"sec-sb-{name}"
    proj = re.sub(r"[^a-z0-9_-]+", "-", raw.lower()).strip("-_")
    if not proj or not proj[0].isalnum():
        proj = f"sec-sb-{proj.lstrip('-_') or 'app'}"
    return proj[:63]


def validate_memory(memory: str) -> str:
    if not MEMORY_RE.fullmatch(memory):
        raise ValueError(f"invalid --memory value {memory!r} (expected e.g. 4g, 512m)")
    return memory


def validate_cpus(cpus: str) -> str:
    try:
        val = float(cpus)
    except ValueError as exc:
        raise ValueError(f"invalid --cpus value {cpus!r}") from exc
    if not math.isfinite(val) or val <= 0:
        raise ValueError("--cpus must be a positive finite number")
    return f"{val:g}"


def validate_port(port: int, label: str = "port") -> int:
    if port < 1 or port > 65535:
        raise ValueError(f"{label} must be between 1 and 65535, got {port}")
    return port


def parse_extra_port(spec: str) -> tuple[int, int]:
    parts = spec.split(":")
    if len(parts) != 2:
        raise ValueError(
            f"invalid --extra-port {spec!r}; pass HOST:CONTAINER (always bound to 127.0.0.1)"
        )
    try:
        host_p = int(parts[0])
        cont_p = int(parts[1])
    except ValueError as exc:
        raise ValueError(f"invalid --extra-port {spec!r}; ports must be integers") from exc
    return validate_port(host_p, "extra host port"), validate_port(cont_p, "extra container port")


def strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for i, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1].isspace():
                return line[:i]
    return line


def unquote(val: str) -> str:
    val = val.strip()
    if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
        return val[1:-1]
    return val


def validate_short_port_binding(raw: str, lineno: int) -> str | None:
    """Validate a Docker Compose short-syntax port string. Returns error message or None."""
    s = unquote(raw).strip()
    if not s:
        return None
    # Strip trailing protocol suffix such as /tcp, /udp, /sctp.
    s = re.sub(r"/(?:tcp|udp|sctp)$", "", s, flags=re.IGNORECASE)
    if s.startswith("["):
        if "]" not in s:
            return f"line {lineno}: malformed IPv6 port binding {raw!r}"
        host_ip, rest = s[1:].split("]", 1)
        if not rest.startswith(":"):
            return f"line {lineno}: malformed IPv6 port binding {raw!r}"
        if host_ip != "::1":
            return f"line {lineno}: non-loopback port binding {raw!r} (only 127.0.0.1 or [::1] allowed)"
        return None
    if ":" not in s:
        # Container-only exposed port, not published on host.
        return None
    parts = s.split(":")
    if len(parts) == 2:
        # e.g. "8080:8080" or ":8080" binds to 0.0.0.0 by default in Docker.
        return (
            f"line {lineno}: implicit all-interface port binding {raw!r}; "
            "explicitly bind to 127.0.0.1:<host>:<container>"
        )
    if len(parts) == 3:
        host_ip = parts[0].strip()
        if host_ip not in ("127.0.0.1", "localhost"):
            return (
                f"line {lineno}: non-loopback port binding {raw!r}; "
                "must bind to 127.0.0.1:<host>:<container>"
            )
        return None
    return f"line {lineno}: unsupported/ambiguous port binding {raw!r}; use 127.0.0.1:<host>:<container>"


def split_flow_items(flow: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    for ch in flow:
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        if ch == "," and not in_single and not in_double:
            item = "".join(buf).strip()
            if item:
                items.append(item)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def parse_and_validate_compose(path: Path) -> tuple[list[str], dict[str, set[str]], list[str]]:
    """Inspect a compose YAML file (stdlib only) for service names, limits, and unsafe ports."""
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    errors: list[str] = []
    services: list[str] = []
    service_keys: dict[str, set[str]] = {}

    in_services = False
    services_indent = -1
    svc_indent = -1
    current_svc: str | None = None

    in_ports = False
    ports_indent = -1
    in_long_port = False
    long_port_indent = -1
    long_port_host_ip: str | None = None
    long_port_has_published = False
    long_port_start_line = 0

    def flush_long_port() -> None:
        nonlocal in_long_port, long_port_host_ip, long_port_has_published
        if in_long_port and long_port_has_published:
            ip = (long_port_host_ip or "").strip()
            if ip not in LOOPBACK_HOSTS:
                errors.append(
                    f"line {long_port_start_line}: long-syntax port binding requires "
                    f"host_ip: 127.0.0.1 (got {ip!r})"
                )
        in_long_port = False
        long_port_host_ip = None
        long_port_has_published = False

    for lineno, raw_line in enumerate(lines, start=1):
        clean = strip_yaml_comment(raw_line).rstrip()
        if not clean.strip():
            continue
        indent = len(clean) - len(clean.lstrip(" "))
        stripped = clean.strip()

        if in_long_port and indent <= long_port_indent and not (
            indent == long_port_indent and stripped.startswith("-")
        ):
            flush_long_port()

        if in_ports and indent <= ports_indent and not (
            indent == ports_indent and stripped.startswith("-")
        ):
            flush_long_port()
            in_ports = False

        if re.match(r"^services\s*:\s*$", stripped) and indent == 0:
            in_services = True
            services_indent = indent
            svc_indent = -1
            current_svc = None
            continue

        if in_services and indent <= services_indent and not stripped.startswith("-"):
            flush_long_port()
            in_services = False
            in_ports = False
            current_svc = None

        if in_services:
            if svc_indent == -1 and indent > services_indent and not stripped.startswith("-"):
                svc_indent = indent
            if indent == svc_indent and ":" in stripped and not stripped.startswith("-"):
                key = unquote(stripped.split(":", 1)[0])
                if key and not key.startswith("<<"):
                    current_svc = key
                    if key not in service_keys:
                        services.append(key)
                        service_keys[key] = set()
                continue
            if current_svc is not None and svc_indent != -1 and indent > svc_indent:
                if not in_ports and ":" in stripped and not stripped.startswith("-"):
                    skey = unquote(stripped.split(":", 1)[0])
                    if indent <= svc_indent + 4:
                        service_keys[current_svc].add(skey)

        if re.match(r"^network_mode\s*:\s*['\"]?host['\"]?\s*$", stripped, re.IGNORECASE):
            errors.append(
                f"line {lineno}: network_mode: host is forbidden in sandboxes "
                "(breaks 127.0.0.1 isolation)"
            )

        if in_ports:
            if stripped.startswith("-"):
                flush_long_port()
                item = stripped[1:].strip()
                if not item:
                    in_long_port = True
                    long_port_indent = indent
                    long_port_start_line = lineno
                    continue
                if re.match(r"^(?:mode|target|published|protocol|host_ip|app_protocol|name)\s*:", item):
                    in_long_port = True
                    long_port_indent = indent
                    long_port_start_line = lineno
                    k, v = item.split(":", 1)
                    k = k.strip()
                    v = unquote(v)
                    if k == "host_ip":
                        long_port_host_ip = v
                    elif k == "published":
                        long_port_has_published = True
                    continue
                err = validate_short_port_binding(item, lineno)
                if err:
                    errors.append(err)
            elif in_long_port and ":" in stripped:
                k, v = stripped.split(":", 1)
                k = k.strip()
                v = unquote(v)
                if k == "host_ip":
                    long_port_host_ip = v
                elif k == "published":
                    long_port_has_published = True
            continue

        m = re.match(r"^ports\s*:\s*(.*)$", stripped)
        if m:
            rest = m.group(1).strip()
            if rest.startswith("[") and rest.endswith("]"):
                for item in split_flow_items(rest[1:-1]):
                    err = validate_short_port_binding(item, lineno)
                    if err:
                        errors.append(err)
            elif rest:
                err = validate_short_port_binding(rest, lineno)
                if err:
                    errors.append(err)
            else:
                in_ports = True
                ports_indent = indent

    flush_long_port()
    return services, service_keys, errors


def inspect_container(cname: str) -> dict | None:
    p = run_cmd(["docker", "inspect", cname], timeout=10)
    if p.returncode != 0:
        return None
    try:
        data = json.loads(p.stdout)
        return data[0] if data else None
    except json.JSONDecodeError:
        return None


def container_labels(info: dict) -> dict[str, str]:
    cfg = info.get("Config") or {}
    return cfg.get("Labels") or {}


def is_sandbox_container(info: dict) -> bool:
    return container_labels(info).get(SANDBOX_LABEL) == "true"


def check_tcp(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def wait_for_clickhouse(cname: str, port: int, timeout: float) -> tuple[bool, str]:
    url = f"http://127.0.0.1:{port}/ping"
    deadline = time.monotonic() + timeout
    last_err = "not started"
    while time.monotonic() < deadline:
        info = inspect_container(cname)
        if info and not (info.get("State") or {}).get("Running"):
            return False, f"container exited with code {(info.get('State') or {}).get('ExitCode')}"
        try:
            with urllib.request.urlopen(url, timeout=2.0) as resp:
                body = resp.read().decode("utf-8", errors="replace").strip()
                if resp.status == 200 and body == "Ok.":
                    return True, f"GET {url} -> Ok."
                last_err = f"HTTP {resp.status}: {body!r}"
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            last_err = str(exc)
        time.sleep(1.0)
    return False, f"timeout waiting for {url} ({last_err})"


def wait_for_postgres(cname: str, timeout: float) -> tuple[bool, str]:
    deadline = time.monotonic() + timeout
    last_err = "not started"
    while time.monotonic() < deadline:
        info = inspect_container(cname)
        if info and not (info.get("State") or {}).get("Running"):
            return False, f"container exited with code {(info.get('State') or {}).get('ExitCode')}"
        p = run_cmd(["docker", "exec", cname, "pg_isready", "-U", "postgres"], timeout=5)
        if p.returncode == 0:
            return True, (p.stdout or "pg_isready OK").strip()
        last_err = (p.stderr or p.stdout).strip() or f"rc={p.returncode}"
        time.sleep(1.0)
    return False, f"timeout waiting for pg_isready ({last_err})"


def wait_for_kafka(cname: str, port: int, timeout: float) -> tuple[bool, str]:
    deadline = time.monotonic() + timeout
    last_err = "not started"
    while time.monotonic() < deadline:
        info = inspect_container(cname)
        if info and not (info.get("State") or {}).get("Running"):
            return False, f"container exited with code {(info.get('State') or {}).get('ExitCode')}"
        if check_tcp("127.0.0.1", port, timeout=1.5):
            p = run_cmd(
                [
                    "docker",
                    "exec",
                    cname,
                    "/opt/kafka/bin/kafka-broker-api-versions.sh",
                    "--bootstrap-server",
                    "localhost:9092",
                ],
                timeout=10,
            )
            if p.returncode == 0:
                return True, f"broker API ready on 127.0.0.1:{port}"
            last_err = (p.stderr or p.stdout).strip().splitlines()[-1:] or [f"rc={p.returncode}"]
            last_err = str(last_err[0])[:160]
        else:
            last_err = f"tcp 127.0.0.1:{port} closed"
        time.sleep(1.5)
    return False, f"timeout waiting for kafka broker ({last_err})"


def parse_compose_ps(output: str) -> list[dict]:
    text = output.strip()
    if not text:
        return []
    if text.startswith("["):
        data = json.loads(text)
        return data if isinstance(data, list) else []
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        rows.append(json.loads(line))
    return rows


def wait_for_compose(proj: str, timeout: float) -> tuple[bool, str]:
    deadline = time.monotonic() + timeout
    last_msg = "no containers"
    while time.monotonic() < deadline:
        p = run_cmd(["docker", "compose", "-p", proj, "ps", "-a", "--format", "json"], timeout=10)
        if p.returncode != 0:
            last_msg = (p.stderr or p.stdout).strip()
            time.sleep(1.0)
            continue
        try:
            rows = parse_compose_ps(p.stdout)
        except json.JSONDecodeError as exc:
            last_msg = f"failed to parse compose ps output: {exc}"
            time.sleep(1.0)
            continue
        if not rows:
            last_msg = "waiting for compose services"
            time.sleep(1.0)
            continue
        bad = []
        pending = []
        for row in rows:
            svc = row.get("Service") or row.get("Name") or "service"
            state = str(row.get("State") or "").lower()
            health = str(row.get("Health") or "").lower()
            if state in ("exited", "dead"):
                bad.append(f"{svc}={state}")
            elif state != "running":
                pending.append(f"{svc}={state or 'unknown'}")
            elif health == "unhealthy":
                bad.append(f"{svc}=unhealthy")
            elif health == "starting":
                pending.append(f"{svc}=starting")
        if bad:
            return False, f"compose service failure: {', '.join(bad)}"
        if not pending:
            return True, f"{len(rows)} compose service(s) running/healthy"
        last_msg = f"pending: {', '.join(pending)}"
        time.sleep(1.5)
    return False, f"timeout waiting for compose project {proj} ({last_msg})"


def print_tail_logs(target: list[str]) -> None:
    p = run_cmd(target, timeout=15)
    out = (p.stdout + p.stderr).strip()
    if out:
        print("--- container logs (tail) ---", file=sys.stderr)
        print(out, file=sys.stderr)


def build_compose_override(
    services: list[str],
    service_keys: dict[str, set[str]],
    cname: str,
    proj: str,
    memory: str,
    cpus: str,
) -> str:
    lines = ["services:"]
    for svc in services:
        keys = service_keys.get(svc, set())
        lines.append(f"  {svc}:")
        if "mem_limit" not in keys and "deploy" not in keys:
            lines.append(f'    mem_limit: "{memory}"')
        if "cpus" not in keys and "deploy" not in keys:
            lines.append(f"    cpus: {cpus}")
        lines.append("    labels:")
        lines.append(f'      {SANDBOX_LABEL}: "true"')
        lines.append(f'      {TEMPLATE_LABEL}: "compose"')
        lines.append(f'      {NAME_LABEL}: "{cname}"')
        lines.append(f'      sec-research-compose-project: "{proj}"')
    return "\n".join(lines) + "\n"


def cmd_up_compose(args: argparse.Namespace) -> int:
    if not args.compose_file:
        return fail("template 'compose' requires --compose-file <path>")
    compose_path = Path(args.compose_file).expanduser().resolve()
    if not compose_path.is_file():
        return fail(f"compose file not found: {compose_path}")

    services, service_keys, errors = parse_and_validate_compose(compose_path)
    if errors:
        print("sandbox.py: rejected unsafe compose file:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 2
    if not services:
        return fail(f"no services found under 'services:' in {compose_path}")

    raw_name = args.name or f"sec-sb-compose-{compose_path.parent.name or compose_path.stem}"
    cname = validate_name(re.sub(r"[^a-zA-Z0-9_.-]+", "-", raw_name).strip(".-") or "sec-sb-compose")
    proj = compose_project_name(cname)

    # Guard against colliding with an unrelated compose project.
    existing = run_cmd(
        ["docker", "ps", "-a", "--filter", f"label={PROJECT_LABEL}={proj}", "--format", "{{.ID}}"],
        timeout=10,
    )
    existing_ids = [x.strip() for x in existing.stdout.splitlines() if x.strip()]
    if existing_ids:
        for cid in existing_ids:
            info = inspect_container(cid)
            if not info or not is_sandbox_container(info):
                return fail(f"compose project {proj!r} has non-sandbox containers; refusing to touch")
        return fail(f"compose sandbox {proj!r} already exists; run `sandbox.py down {proj}` first")

    override_text = build_compose_override(services, service_keys, cname, proj, args.memory, args.cpus)
    override_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".yml", prefix="sec-sb-override-", delete=False, encoding="utf-8"
        ) as tf:
            tf.write(override_text)
            override_path = Path(tf.name)
        p = run_cmd(
            [
                "docker",
                "compose",
                "-f",
                str(compose_path),
                "-f",
                str(override_path),
                "-p",
                proj,
                "up",
                "-d",
            ],
            timeout=max(args.timeout + 60, 180),
        )
        if p.returncode != 0:
            sys.stderr.write(p.stdout + p.stderr)
            return fail(f"docker compose up failed (rc={p.returncode})", p.returncode or 1)
    finally:
        if override_path and override_path.exists():
            override_path.unlink(missing_ok=True)

    ready, msg = wait_for_compose(proj, args.timeout)
    if not ready:
        print_tail_logs(["docker", "compose", "-p", proj, "logs", "--tail", "30"])
        return fail(f"{msg} (clean up with `python3 tools/sandbox.py down {proj}`)", 1)
    print(f"sandbox up: template=compose project={proj} status=ready ({msg})")
    return 0


def cmd_up(args: argparse.Namespace) -> int:
    ensure_docker()
    memory = validate_memory(args.memory)
    cpus = validate_cpus(args.cpus)
    args.memory = memory
    args.cpus = cpus

    if args.template == "compose":
        return cmd_up_compose(args)

    cname = validate_name(args.name or f"sec-sb-{args.template}")
    existing = inspect_container(cname)
    if existing is not None:
        if is_sandbox_container(existing):
            return fail(f"sandbox {cname!r} already exists; run `sandbox.py down {cname}` first")
        return fail(f"container {cname!r} already exists without {SANDBOX_LABEL}=true; refusing to touch")

    host_port = validate_port(args.port if args.port is not None else DEFAULT_PORTS[args.template])
    extra_ports = [parse_extra_port(spec) for spec in args.extra_port]

    cmd = [
        "docker",
        "run",
        "-d",
        "--name",
        cname,
        "--memory",
        memory,
        "--cpus",
        cpus,
        "--label",
        f"{SANDBOX_LABEL}=true",
        "--label",
        f"{TEMPLATE_LABEL}={args.template}",
        "--label",
        f"{NAME_LABEL}={cname}",
    ]

    if args.template == "clickhouse":
        image = "clickhouse/clickhouse-server:24.8-alpine"
        cmd += ["-p", f"127.0.0.1:{host_port}:8123"]
        for hp, cp in extra_ports:
            cmd += ["-p", f"127.0.0.1:{hp}:{cp}"]
        cmd += [
            "-e", "CLICKHOUSE_USER=default",
            "-e", "CLICKHOUSE_PASSWORD=example_local_pw",
            "-e", "CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1",
            image,
        ]
    elif args.template == "postgres":
        image = "postgres:16-alpine"
        cmd += ["-p", f"127.0.0.1:{host_port}:5432"]
        for hp, cp in extra_ports:
            cmd += ["-p", f"127.0.0.1:{hp}:{cp}"]
        cmd += ["-e", "POSTGRES_PASSWORD=example_local_pw", image]
    elif args.template == "kafka":
        image = "apache/kafka:3.8.0"
        cmd += ["-p", f"127.0.0.1:{host_port}:9092"]
        for hp, cp in extra_ports:
            cmd += ["-p", f"127.0.0.1:{hp}:{cp}"]
        cmd += [
            "-e", "KAFKA_NODE_ID=1",
            "-e", "KAFKA_PROCESS_ROLES=broker,controller",
            "-e", "KAFKA_LISTENERS=PLAINTEXT://:9092,CONTROLLER://:9093",
            "-e", f"KAFKA_ADVERTISED_LISTENERS=PLAINTEXT://127.0.0.1:{host_port}",
            "-e", "KAFKA_LISTENER_SECURITY_PROTOCOL_MAP=CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT",
            "-e", "KAFKA_CONTROLLER_LISTENER_NAMES=CONTROLLER",
            "-e", "KAFKA_CONTROLLER_QUORUM_VOTERS=1@localhost:9093",
            "-e", "KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR=1",
            "-e", "KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR=1",
            "-e", "KAFKA_TRANSACTION_STATE_LOG_MIN_ISR=1",
            "-e", "KAFKA_GROUP_INITIAL_REBALANCE_DELAY_MS=0",
            image,
        ]
    else:
        return fail(f"unknown template: {args.template}")

    p = run_cmd(cmd, timeout=max(args.timeout + 120, 180))
    if p.returncode != 0:
        sys.stderr.write(p.stdout + p.stderr)
        return fail(f"docker run failed (rc={p.returncode})", p.returncode or 1)

    if args.template == "clickhouse":
        ready, msg = wait_for_clickhouse(cname, host_port, args.timeout)
    elif args.template == "postgres":
        ready, msg = wait_for_postgres(cname, args.timeout)
    else:
        ready, msg = wait_for_kafka(cname, host_port, args.timeout)

    if not ready:
        print_tail_logs(["docker", "logs", "--tail", "30", cname])
        return fail(f"{msg} (clean up with `python3 tools/sandbox.py down {cname}`)", 1)

    print(
        f"sandbox up: name={cname} template={args.template} "
        f"bind=127.0.0.1:{host_port} memory={memory} cpus={cpus} status=ready ({msg})"
    )
    return 0


def cmd_exec(args: argparse.Namespace) -> int:
    ensure_docker()
    cname = validate_name(args.name)
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        return fail("no command supplied (use `exec <cname> -- <cmd...>`)")
    info = inspect_container(cname)
    if info is None:
        return fail(f"container not found: {cname}")
    if not is_sandbox_container(info):
        return fail(f"container {cname!r} lacks {SANDBOX_LABEL}=true; refusing to exec")
    proc = subprocess.run(["docker", "exec", cname, *command], check=False)
    return proc.returncode


def list_sandbox_containers() -> list[dict]:
    p = run_cmd(
        ["docker", "ps", "-a", "--filter", f"label={SANDBOX_LABEL}=true", "--format", "{{json .}}"],
        timeout=10,
    )
    if p.returncode != 0:
        raise RuntimeError((p.stderr or p.stdout).strip() or "docker ps failed")
    rows = []
    for line in p.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        rows.append(json.loads(line))
    return rows


def cmd_status(_args: argparse.Namespace) -> int:
    ensure_docker()
    rows = list_sandbox_containers()
    if not rows:
        print("no active or stopped sandbox containers")
        return 0
    print(f"{'NAME':<28} {'TEMPLATE':<12} {'STATE':<10} {'PORTS':<30} {'STATUS'}")
    for row in rows:
        labels_raw = row.get("Labels") or ""
        tpl = ""
        for item in labels_raw.split(","):
            if item.startswith(f"{TEMPLATE_LABEL}="):
                tpl = item.split("=", 1)[1]
                break
        name = str(row.get("Names") or "")[:28]
        state = str(row.get("State") or "")[:10]
        ports = str(row.get("Ports") or "")[:30]
        status = str(row.get("Status") or "")
        print(f"{name:<28} {tpl:<12} {state:<10} {ports:<30} {status}")
    return 0


def remove_compose_project(proj: str) -> int:
    p = run_cmd(
        ["docker", "ps", "-a", "--filter", f"label={PROJECT_LABEL}={proj}", "--format", "{{.ID}}"],
        timeout=10,
    )
    cids = [x.strip() for x in p.stdout.splitlines() if x.strip()]
    if not cids:
        return 0
    for cid in cids:
        info = inspect_container(cid)
        if not info or not is_sandbox_container(info):
            return fail(f"compose project {proj!r} contains unlabeled container {cid}; refusing to remove")
    down = run_cmd(["docker", "compose", "-p", proj, "down", "-v", "--remove-orphans"], timeout=60)
    if down.returncode != 0:
        sys.stderr.write(down.stdout + down.stderr)
        return fail(f"docker compose down failed for project {proj!r}", down.returncode or 1)
    print(f"removed compose sandbox project: {proj}")
    return 0


def cmd_down(args: argparse.Namespace) -> int:
    ensure_docker()
    if args.all and args.name:
        return fail("pass either <cname> or --all, not both")
    if not args.all and not args.name:
        return fail("specify <cname> or --all")

    if args.all:
        rows = list_sandbox_containers()
        if not rows:
            print("no sandbox containers to remove")
            return 0
        compose_projects: set[str] = set()
        standalone_ids: list[tuple[str, str]] = []
        for row in rows:
            cid = str(row.get("ID") or "")
            name = str(row.get("Names") or cid)
            labels_raw = row.get("Labels") or ""
            proj = ""
            for item in labels_raw.split(","):
                if item.startswith(f"{PROJECT_LABEL}="):
                    proj = item.split("=", 1)[1]
                    break
            if proj:
                compose_projects.add(proj)
            else:
                standalone_ids.append((cid, name))
        rc = 0
        for proj in sorted(compose_projects):
            if remove_compose_project(proj) != 0:
                rc = 1
        for cid, name in standalone_ids:
            rm = run_cmd(["docker", "rm", "-fv", cid], timeout=30)
            if rm.returncode != 0:
                sys.stderr.write(rm.stdout + rm.stderr)
                rc = 1
            else:
                print(f"removed sandbox container: {name}")
        return rc

    target = validate_name(args.name)
    # Check standalone container first.
    info = inspect_container(target)
    if info is not None:
        if not is_sandbox_container(info):
            return fail(f"container {target!r} lacks {SANDBOX_LABEL}=true; refusing to remove")
        proj = container_labels(info).get(PROJECT_LABEL)
        if proj:
            return remove_compose_project(proj)
        rm = run_cmd(["docker", "rm", "-fv", target], timeout=30)
        if rm.returncode != 0:
            sys.stderr.write(rm.stdout + rm.stderr)
            return fail(f"failed to remove container {target!r}", rm.returncode or 1)
        print(f"removed sandbox container: {target}")
        return 0

    # Otherwise check if target matches a compose project name (raw or normalized).
    for cand in dict.fromkeys((target, compose_project_name(target))):
        p = run_cmd(
            ["docker", "ps", "-a", "--filter", f"label={PROJECT_LABEL}={cand}", "--format", "{{.ID}}"],
            timeout=10,
        )
        if p.stdout.strip():
            return remove_compose_project(cand)

    return fail(f"no sandbox container or compose project found for {target!r}", 1)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Manage loopback-only Docker sandboxes for local security verification."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("up", help="start a sandbox template and wait for readiness")
    p.add_argument("template", choices=TEMPLATES)
    p.add_argument("--name", help="container or compose project name (default: sec-sb-<template>)")
    p.add_argument("--memory", default="4g", help="memory limit (default: 4g)")
    p.add_argument("--cpus", default="2", help="CPU limit (default: 2)")
    p.add_argument("--port", type=int, default=None, help="host loopback port override")
    p.add_argument(
        "--extra-port",
        action="append",
        default=[],
        help="additional loopback mapping HOST:CONTAINER (repeatable)",
    )
    p.add_argument("--compose-file", help="path to docker-compose YAML (for template 'compose')")
    p.add_argument("--timeout", type=float, default=90.0, help="readiness timeout in seconds (default: 90)")
    p.set_defaults(func=cmd_up)

    p = sub.add_parser("exec", help="execute a command inside a labeled sandbox container")
    p.add_argument("name", help="sandbox container name")
    p.add_argument("command", nargs=argparse.REMAINDER, help="use `-- <command> [args...]`")
    p.set_defaults(func=cmd_exec)

    p = sub.add_parser("status", help="list all labeled sandbox containers")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("down", help="tear down a sandbox container/project or --all")
    p.add_argument("name", nargs="?", help="sandbox container or compose project name")
    p.add_argument("--all", action="store_true", help="remove all labeled sandboxes")
    p.set_defaults(func=cmd_down)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, RuntimeError) as exc:
        return fail(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
