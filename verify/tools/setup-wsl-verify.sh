#!/usr/bin/env bash
# Bootstrap the Ubuntu-Verify WSL2 distro for security verification work.
# Idempotent. Usage (from PowerShell):
#   wsl.exe -d Ubuntu-Verify bash /mnt/c/<repo>/verify/tools/wsl-exec.sh `
#     /mnt/c/<repo>/verify/tools/setup-wsl-verify.sh [base|rust|runtime|all]
# Steps: base = apt packages; rust = rustup minimal + rustfmt/clippy;
#        runtime = Go + Node user-local installs under /usr/local.
set -euo pipefail

STEP="${1:-all}"

# Proxy: prefer host loopback (mirrored/localhost-forwarded), else gateway IP.
pick_proxy() {
  if curl -sS --max-time 8 -x http://127.0.0.1:7890 -o /dev/null https://pypi.org 2>/dev/null; then
    echo "http://127.0.0.1:7890"
    return
  fi
  local gw
  gw="$(ip route show default 2>/dev/null | awk '{print $3; exit}')"
  if [ -n "$gw" ] && curl -sS --max-time 8 -x "http://$gw:7890" -o /dev/null https://pypi.org 2>/dev/null; then
    echo "http://$gw:7890"
    return
  fi
  echo ""
}

PROXY="$(pick_proxy)"
if [ -n "$PROXY" ]; then
  export http_proxy="$PROXY" https_proxy="$PROXY" HTTP_PROXY="$PROXY" HTTPS_PROXY="$PROXY"
  export NO_PROXY="${NO_PROXY:-127.0.0.1,localhost,::1}"
  export no_proxy="${no_proxy:-127.0.0.1,localhost,::1}"
  echo "proxy: $PROXY"
else
  echo "proxy: none (direct)"
fi

if [ "$STEP" = "base" ] || [ "$STEP" = "all" ]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y --fix-missing \
    ca-certificates curl git build-essential pkg-config libssl-dev perl \
    python3 python3-venv python3-pip jq ripgrep fd-find sqlite3 unzip xz-utils \
    openssh-client less file procps || apt-get install -y --fix-missing \
    ca-certificates curl git build-essential pkg-config libssl-dev perl \
    python3 python3-venv python3-pip jq ripgrep fd-find sqlite3 unzip xz-utils \
    openssh-client less file procps
  echo BASE_OK
fi

if [ "$STEP" = "rust" ] || [ "$STEP" = "all" ]; then
  export PATH="$HOME/.cargo/bin:$PATH"
  if [ ! -x "$HOME/.cargo/bin/cargo" ]; then
    curl -sSL https://sh.rustup.rs -o /tmp/rustup-init.sh
    bash /tmp/rustup-init.sh -y --profile minimal --default-toolchain stable
  fi
  rustup component add rustfmt clippy || true
  for b in cargo rustc rustfmt cargo-fmt rustup; do
    ln -sf "$HOME/.cargo/bin/$b" "/usr/local/bin/$b" 2>/dev/null || true
  done
  cargo --version && rustc --version
  echo RUST_OK
fi

if [ "$STEP" = "runtime" ] || [ "$STEP" = "all" ]; then
  # Go (pinned to the version already used on the Windows host at setup time)
  if [ ! -x /usr/local/go/bin/go ]; then
    curl -sSL https://go.dev/dl/go1.27.4.linux-amd64.tar.gz -o /tmp/go.tar.gz
    rm -rf /usr/local/go
    tar -C /usr/local -xzf /tmp/go.tar.gz
  fi
  ln -sf /usr/local/go/bin/go /usr/local/bin/go
  ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt
  go version || true
  # Node 22 LTS
  if [ ! -x /usr/local/lib/nodejs/bin/node ]; then
    curl -sSL https://nodejs.org/dist/v22.14.0/node-v22.14.0-linux-x64.tar.xz -o /tmp/node.tar.xz
    mkdir -p /usr/local/lib/nodejs
    tar -xJf /tmp/node.tar.xz -C /usr/local/lib/nodejs --strip-components=1
  fi
  for b in node npm npx corepack; do
    ln -sf "/usr/local/lib/nodejs/bin/$b" "/usr/local/bin/$b" 2>/dev/null || true
  done
  node --version || true
  npm --version || true
  echo RUNTIME_OK
fi

echo SETUP_DONE step=$STEP
