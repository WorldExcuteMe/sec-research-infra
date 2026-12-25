#!/usr/bin/env bash
# Layered idempotent environment bootstrap for agy --remote-agent (100GB Linux).
#
# Usage:
#   bash tools/bootstrap_remote.sh                         # Base layer (<30s) + probe
#   bash tools/bootstrap_remote.sh --probe-only            # Probe only -> backlog/env-capabilities.json
#   bash tools/bootstrap_remote.sh --stack go,rust,python  # Install requested stacks + probe
#   bash tools/bootstrap_remote.sh --stack services,docker # Check Docker; install native services fallback
#   bash tools/bootstrap_remote.sh --stack semgrep,codeql  # Install Semgrep and CodeQL CLI (amd64)
#   bash tools/bootstrap_remote.sh --stack all             # Install all stacks + probe
#
# Output:
#   backlog/env-capabilities.json (gitignored)

set -euo pipefail

STACKS=""
PROBE_ONLY=0
OUT_PATH="backlog/env-capabilities.json"
LOCAL_BIN="${HOME}/.local/bin"
mkdir -p "${LOCAL_BIN}"
export PATH="${LOCAL_BIN}:${HOME}/.cargo/bin:/usr/local/go/bin:${HOME}/.local/go/bin:${PATH}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --stack)
      STACKS="${2:-}"
      shift 2
      ;;
    --probe-only)
      PROBE_ONLY=1
      shift
      ;;
    --out)
      OUT_PATH="${2:-backlog/env-capabilities.json}"
      shift 2
      ;;
    -h|--help)
      sed -n '2,14p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

log() { printf '[bootstrap] %s\n' "$*"; }
has_cmd() { command -v "$1" >/dev/null 2>&1; }

SUDO=""
if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
  SUDO=""
elif has_cmd sudo && sudo -n true >/dev/null 2>&1; then
  SUDO="sudo"
fi
CAN_APT=0
if has_cmd apt-get && { [[ "${EUID:-$(id -u)}" -eq 0 ]] || [[ -n "${SUDO}" ]]; }; then
  CAN_APT=1
fi

APT_UPDATED=0
apt_install() {
  if [[ "${CAN_APT}" -ne 1 ]]; then
    log "skip apt install ($*): no passwordless sudo/root"
    return 1
  fi
  if [[ "${APT_UPDATED}" -eq 0 ]]; then
    ${SUDO} env DEBIAN_FRONTEND=noninteractive apt-get update -qq || true
    APT_UPDATED=1
  fi
  ${SUDO} env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@"
}

arch_slug() {
  local m
  m="$(uname -m)"
  case "$m" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *) echo "$m" ;;
  esac
}

install_ast_grep_binary() {
  if has_cmd ast-grep; then return 0; fi
  local a target url tmp
  a="$(arch_slug)"
  case "$a" in
    amd64) target="x86_64-unknown-linux-gnu" ;;
    arm64) target="aarch64-unknown-linux-gnu" ;;
    *) log "skip ast-grep: unsupported arch ${a}"; return 0 ;;
  esac
  if has_cmd curl && has_cmd unzip; then
    tmp="$(mktemp -d)"
    url="$(curl -fsSL https://api.github.com/repos/ast-grep/ast-grep/releases/latest \
      | python3 -c 'import json,sys; t=sys.argv[1]; d=json.load(sys.stdin); print(next((a["browser_download_url"] for a in d.get("assets",[]) if t in a.get("name","") and a.get("name","").endswith(".zip")), ""))' "${target}" 2>/dev/null || true)"
    if [[ -n "${url}" ]]; then
      log "installing ast-grep from release tarball..."
      if curl -fsSL "${url}" -o "${tmp}/sg.zip" && unzip -qo "${tmp}/sg.zip" -d "${tmp}/out"; then
        local bin
        bin="$(find "${tmp}/out" -type f -name 'ast-grep' | head -n1 || true)"
        if [[ -n "${bin}" ]]; then
          install -m 0755 "${bin}" "${LOCAL_BIN}/ast-grep"
          ln -sf "${LOCAL_BIN}/ast-grep" "${LOCAL_BIN}/sg" 2>/dev/null || true
        fi
      fi
    fi
    rm -rf "${tmp}"
  elif has_cmd npm; then
    log "installing @ast-grep/cli via npm..."
    npm install -g @ast-grep/cli >/dev/null 2>&1 || true
  fi
}

install_base() {
  log "=== Base layer ==="
  local missing_apt=()
  for pair in "curl:curl" "git:git" "jq:jq" "rg:ripgrep" "unzip:unzip" "python3:python3" "gh:gh"; do
    local cmd="${pair%%:*}" pkg="${pair##*:}"
    if ! has_cmd "${cmd}"; then missing_apt+=("${pkg}"); fi
  done
  if ! has_cmd fd && ! has_cmd fdfind; then missing_apt+=("fd-find"); fi
  if [[ "${#missing_apt[@]}" -gt 0 ]]; then
    apt_install "${missing_apt[@]}" || true
  fi
  if ! has_cmd fd && has_cmd fdfind; then
    ln -sf "$(command -v fdfind)" "${LOCAL_BIN}/fd"
  fi
  if ! has_cmd uv && has_cmd curl; then
    log "installing uv..."
    curl -fsSL https://astral.sh/uv/install.sh | sh >/dev/null 2>&1 || true
  fi
  install_ast_grep_binary || true
}

install_python() {
  log "=== Stack: python ==="
  apt_install python3-venv python3-pip || true
  if has_cmd uv; then
    uv tool install --quiet pytest || true
    uv tool install --quiet hypothesis || true
  elif has_cmd python3; then
    python3 -m pip install --user -q pytest hypothesis || true
  fi
}

install_go() {
  log "=== Stack: go ==="
  if has_cmd go; then log "go already installed: $(go version)"; return 0; fi
  apt_install golang-go || {
    local a ver tmp
    a="$(arch_slug)"
    ver="$(curl -fsSL 'https://go.dev/VERSION?m=text' | head -n1 || true)"
    if [[ -n "${ver}" && ( "${a}" == "amd64" || "${a}" == "arm64" ) ]]; then
      tmp="$(mktemp -d)"
      log "installing ${ver} (linux-${a}) into ${HOME}/.local/go..."
      if curl -fsSL "https://go.dev/dl/${ver}.linux-${a}.tar.gz" -o "${tmp}/go.tgz"; then
        rm -rf "${HOME}/.local/go"
        mkdir -p "${HOME}/.local"
        tar -C "${HOME}/.local" -xzf "${tmp}/go.tgz"
      fi
      rm -rf "${tmp}"
    fi
  }
}

install_rust() {
  log "=== Stack: rust ==="
  if has_cmd cargo; then log "rust already installed: $(rustc --version)"; return 0; fi
  if has_cmd curl; then
    curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --component clippy >/dev/null
    export PATH="${HOME}/.cargo/bin:${PATH}"
  fi
}

install_node() {
  log "=== Stack: node ==="
  if has_cmd node; then log "node already installed: $(node --version)"; return 0; fi
  apt_install nodejs npm || true
}

install_java() {
  log "=== Stack: java ==="
  if has_cmd java; then log "java already installed"; return 0; fi
  apt_install openjdk-21-jdk maven gradle || apt_install default-jdk maven || true
}

install_cpp() {
  log "=== Stack: cpp ==="
  apt_install build-essential cmake ninja-build clang lld gdb || true
}

install_services() {
  log "=== Stack: services (native Docker-free fallback) ==="
  apt_install postgresql redis-server sqlite3 nginx || true
}

check_or_install_docker() {
  log "=== Stack: docker ==="
  if has_cmd docker && docker info >/dev/null 2>&1; then
    log "docker daemon is usable"
    return 0
  fi
  if ! has_cmd docker && [[ "${CAN_APT}" -eq 1 ]]; then
    apt_install docker.io || true
  fi
  if has_cmd docker && docker info >/dev/null 2>&1; then
    log "docker daemon is usable after install"
  else
    log "docker daemon NOT usable in this environment (expected in unprivileged cloud microVMs); use '--stack services' for native Postgres/Redis/SQLite."
  fi
}

install_semgrep() {
  log "=== Stack: semgrep ==="
  if has_cmd semgrep; then
    log "semgrep already installed: $(semgrep --version 2>/dev/null | head -n1 || echo ok)"
    return 0
  fi
  if has_cmd uv; then
    uv tool install --quiet semgrep || true
  elif has_cmd python3; then
    python3 -m pip install --user -q semgrep || true
  else
    log "skip semgrep: neither uv nor python3 available"
  fi
}

install_codeql() {
  log "=== Stack: codeql ==="
  if has_cmd codeql; then
    log "codeql already installed: $(codeql --version 2>/dev/null | head -n1 || echo ok)"
    return 0
  fi
  local a url tmp bin src_dir
  a="$(arch_slug)"
  if [[ "${a}" != "amd64" ]]; then
    log "skip codeql: official codeql-linux64.zip requires amd64/x86_64 (detected ${a})"
    return 0
  fi
  if ! has_cmd curl || ! has_cmd unzip; then
    log "skip codeql: curl and unzip are required"
    return 0
  fi
  url="$(curl -fsSL https://api.github.com/repos/github/codeql-cli-binaries/releases/latest \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); print(next((a["browser_download_url"] for a in d.get("assets",[]) if a.get("name") == "codeql-linux64.zip"), ""))' 2>/dev/null || true)"
  if [[ -z "${url}" ]]; then
    log "skip codeql: could not resolve latest codeql-linux64.zip release URL"
    return 0
  fi
  tmp="$(mktemp -d)"
  log "downloading CodeQL CLI from ${url}..."
  if curl -fsSL "${url}" -o "${tmp}/codeql-linux64.zip" && unzip -qo "${tmp}/codeql-linux64.zip" -d "${tmp}/out"; then
    bin="$(find "${tmp}/out" -maxdepth 2 -type f -name 'codeql' | head -n1 || true)"
    if [[ -n "${bin}" ]]; then
      src_dir="$(dirname "${bin}")"
      chmod 0755 "${bin}"
      rm -rf "${HOME}/.local/codeql"
      mkdir -p "${HOME}/.local"
      mv "${src_dir}" "${HOME}/.local/codeql"
      ln -sf "${HOME}/.local/codeql/codeql" "${LOCAL_BIN}/codeql"
      log "installed codeql into ${HOME}/.local/codeql (symlinked ${LOCAL_BIN}/codeql)"
    else
      log "failed to locate codeql binary inside extracted archive"
    fi
  else
    log "failed to download or extract codeql-linux64.zip"
  fi
  rm -rf "${tmp}"
}

if [[ "${PROBE_ONLY}" -eq 0 ]]; then
  install_base
  if [[ -n "${STACKS}" ]]; then
    if [[ "${STACKS}" == "all" ]]; then
      STACKS="python,go,rust,node,java,cpp,services,docker,semgrep,codeql"
    fi
    IFS=',' read -r -a arr <<< "${STACKS}"
    for s in "${arr[@]}"; do
      s="$(echo "${s}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
      case "${s}" in
        "") ;;
        python) install_python ;;
        go) install_go ;;
        rust) install_rust ;;
        node) install_node ;;
        java) install_java ;;
        cpp|c++) install_cpp ;;
        services) install_services ;;
        docker) check_or_install_docker ;;
        semgrep) install_semgrep ;;
        codeql) install_codeql ;;
        *) log "unknown stack: ${s} (valid: python,go,rust,node,java,cpp,services,docker,semgrep,codeql,all)" ;;
      esac
    done
  fi
fi

mkdir -p "$(dirname "${OUT_PATH}")"
OUT_PATH="${OUT_PATH}" CAN_APT="${CAN_APT}" python3 - <<'PY'
import datetime as dt
import json
import os
import pathlib
import platform
import shutil
import subprocess


def run(cmd, timeout=5):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        out = (p.stdout or p.stderr).strip().splitlines()
        return p.returncode, (out[0][:120] if out else "")
    except Exception as e:
        return -1, type(e).__name__


def probe_tool(name, version_args=("--version",), timeout=5):
    path = shutil.which(name)
    if not path:
        return {"available": False}
    rc, ver = run([name, *version_args], timeout=timeout)
    return {"available": True, "path": path, "version": ver if rc == 0 else f"rc={rc}"}


docker_path = shutil.which("docker")
docker_usable = False
docker_note = "docker binary not installed"
if docker_path:
    rc, msg = run(["docker", "info", "--format", "{{.ServerVersion}}"])
    if rc == 0:
        docker_usable = True
        docker_note = f"daemon reachable (server {msg})"
    else:
        docker_note = f"no_dind_privilege_or_daemon ({msg})"

disk = shutil.disk_usage(".")
ram_gb = None
try:
    for line in pathlib.Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemTotal:"):
            ram_gb = round(int(line.split()[1]) / (1024 * 1024), 1)
            break
except Exception:
    pass

tools = {
    "rg": probe_tool("rg"),
    "fd": probe_tool("fd"),
    "ast-grep": probe_tool("ast-grep"),
    "jq": probe_tool("jq"),
    "gh": probe_tool("gh"),
    "git": probe_tool("git"),
    "python3": probe_tool("python3"),
    "uv": probe_tool("uv"),
    "go": probe_tool("go", ("version",)),
    "cargo": probe_tool("cargo"),
    "rustc": probe_tool("rustc"),
    "node": probe_tool("node"),
    "java": probe_tool("java", ("-version",)),
    "clang": probe_tool("clang"),
    "semgrep": probe_tool("semgrep", timeout=10),
    "codeql": probe_tool("codeql", timeout=10),
    "postgres": probe_tool("postgres") if shutil.which("postgres") else probe_tool("psql"),
    "redis-server": probe_tool("redis-server"),
    "sqlite3": probe_tool("sqlite3", ("-version",)),
}

caps = {
    "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
    "os": platform.platform(),
    "arch": platform.machine(),
    "cpu_cores": os.cpu_count(),
    "ram_gb": ram_gb,
    "disk_free_gb": round(disk.free / (1024 ** 3), 1),
    "root_or_sudo": os.environ.get("CAN_APT") == "1",
    "docker_usable": docker_usable,
    "docker_note": docker_note,
    "recommended_service_mode": "docker" if docker_usable else "native_services",
    "tools": tools,
}

out_path = pathlib.Path(os.environ["OUT_PATH"])
out_path.parent.mkdir(parents=True, exist_ok=True)
out_path.write_text(json.dumps(caps, indent=2) + "\n", encoding="utf-8")
avail = [k for k, v in tools.items() if v.get("available")]
print(f"[bootstrap] wrote {out_path} | disk_free={caps['disk_free_gb']}GB | docker_usable={docker_usable} | tools={','.join(avail)}")
PY
