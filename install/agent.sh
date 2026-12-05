#!/usr/bin/env bash
# MCP Tunnel Host Agent Installer / Upgrader / Uninstaller
# Compatible with macOS Bash 3.2 (LaunchAgent) and Linux systemd (user & system).
set -euo pipefail

GATEWAY_URL="${DEFAULT_GATEWAY_URL:-${MCP_TUNNEL_GATEWAY:-wss://mcp.example.com/agent/ws}}"
RELEASE_BASE="${DEFAULT_RELEASE_BASE:-${MCP_TUNNEL_RELEASE_BASE:-https://github.com/jonyhy96/mcp-tunnel/releases}}"
AGENT_ID="${DEFAULT_AGENT_ID:-${MCP_TUNNEL_AGENT_ID:-$(hostname -s 2>/dev/null || hostname)}}"
OWNER_TOKEN="${DEFAULT_OWNER_TOKEN:-${MCP_TUNNEL_OWNER_TOKEN:-}}"
HUB_KEY_VAL="${HUB_KEY:-}"
VERSION="${MCP_TUNNEL_VERSION:-latest}"
ENABLE_LSP="${MCP_TUNNEL_ENABLE_LSP:-false}"
SKILL_DIRS="${MCP_TUNNEL_SKILL_DIRS:-}"
CA_CERT="${MCP_TUNNEL_CA_CERT:-}"

DRY_RUN=0
UNINSTALL=0
PURGE=0

INSTALL_ROOT="${HOME}/.local/share/mcp-tunnel"
BIN_DIR="${HOME}/.local/bin"
STATE_DIR="${HOME}/.mcp-tunnel-agent"
SYMLINK_PATH="${BIN_DIR}/mcp-tunnel-agent"
LABEL="io.mcp-tunnel.agent"

usage() {
  cat <<'EOF'
Usage: agent.sh [options]

Options:
  --gateway <wss://...>      Gateway reverse WebSocket URL
  --agent-id <name>          Logical agent_id (default: hostname)
  --owner-token <token>      Owner token binding this agent to a Portal user
  --release-base <url>       Base URL for binary and .sha256 downloads
  --version <ver>            Release version tag (default: latest)
  --enable-lsp               Enable optional LSP semantic code tools
  --skill-dirs <dirs>        Comma-separated local skill directories
  --ca-cert <path>           Optional PEM CA / self-signed cert path for wss:// gateway
  --dry-run                  Print actions without modifying the system
  --uninstall                Stop service and remove agent binaries
  --purge                    With --uninstall, also remove ~/.mcp-tunnel-agent state & AK
  -h, --help                 Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --gateway) GATEWAY_URL="$2"; shift 2 ;;
    --agent-id) AGENT_ID="$2"; shift 2 ;;
    --owner-token) OWNER_TOKEN="$2"; shift 2 ;;
    --release-base) RELEASE_BASE="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --enable-lsp) ENABLE_LSP="true"; shift ;;
    --skill-dirs) SKILL_DIRS="$2"; shift 2 ;;
    --ca-cert) CA_CERT="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --purge) PURGE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

log() {
  printf '[mcp-tunnel-install] %s\n' "$*"
}

run_cmd() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

detect_platform() {
  OS_RAW="$(uname -s | tr '[:upper:]' '[:lower:]')"
  ARCH_RAW="$(uname -m)"
  case "$OS_RAW" in
    darwin) OS="darwin" ;;
    linux) OS="linux" ;;
    *) echo "Unsupported OS: $OS_RAW" >&2; exit 1 ;;
  esac
  case "$ARCH_RAW" in
    x86_64|amd64) ARCH="amd64" ;;
    arm64|aarch64) ARCH="arm64" ;;
    *) echo "Unsupported architecture: $ARCH_RAW" >&2; exit 1 ;;
  esac
}

verify_sha256() {
  file="$1"
  expected="$2"
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  else
    echo "Neither sha256sum nor shasum found; cannot verify binary checksum." >&2
    return 1
  fi
  if [ "$actual" != "$expected" ]; then
    echo "SHA-256 verification FAILED! expected=$expected actual=$actual" >&2
    return 1
  fi
  log "SHA-256 verified: $actual"
}

uninstall_agent() {
  detect_platform
  log "Uninstalling mcp-tunnel-agent on ${OS}/${ARCH}..."
  if [ "$OS" = "darwin" ]; then
    PLIST="${HOME}/Library/LaunchAgents/${LABEL}.plist"
    if [ -f "$PLIST" ]; then
      run_cmd launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null || true
      run_cmd rm -f "$PLIST"
    fi
  elif [ "$OS" = "linux" ]; then
    if [ "$(id -u)" -eq 0 ]; then
      UNIT="/etc/systemd/system/mcp-tunnel-agent.service"
      run_cmd systemctl disable --now mcp-tunnel-agent.service 2>/dev/null || true
      run_cmd rm -f "$UNIT"
      run_cmd systemctl daemon-reload 2>/dev/null || true
    else
      UNIT="${HOME}/.config/systemd/user/mcp-tunnel-agent.service"
      run_cmd systemctl --user disable --now mcp-tunnel-agent.service 2>/dev/null || true
      run_cmd rm -f "$UNIT"
      run_cmd systemctl --user daemon-reload 2>/dev/null || true
    fi
  fi

  run_cmd rm -f "$SYMLINK_PATH"
  run_cmd rm -rf "$INSTALL_ROOT"
  if [ "$PURGE" -eq 1 ]; then
    log "Purging agent state directory ${STATE_DIR}..."
    run_cmd rm -rf "$STATE_DIR"
  else
    log "Preserved state directory ${STATE_DIR} (pass --uninstall --purge to remove)."
  fi
  log "Uninstall complete."
}

write_env_file() {
  ENV_FILE="${STATE_DIR}/agent.env"
  if [ "$DRY_RUN" -eq 1 ]; then
    log "[dry-run] Would write restricted env file ${ENV_FILE} (mode 0600)"
    return
  fi
  mkdir -p "$STATE_DIR"
  chmod 700 "$STATE_DIR"
  TMP_ENV="${ENV_FILE}.tmp.$$"
  umask 077
  {
    printf 'MCP_TUNNEL_GATEWAY=%s\n' "$GATEWAY_URL"
    printf 'MCP_TUNNEL_AGENT_ID=%s\n' "$AGENT_ID"
    printf 'MCP_TUNNEL_STATE_DIR=%s\n' "$STATE_DIR"
    printf 'MCP_TUNNEL_ENABLE_LSP=%s\n' "$ENABLE_LSP"
    if [ -n "$SKILL_DIRS" ]; then
      printf 'MCP_TUNNEL_SKILL_DIRS=%s\n' "$SKILL_DIRS"
    fi
    if [ -n "$OWNER_TOKEN" ]; then
      printf 'MCP_TUNNEL_OWNER_TOKEN=%s\n' "$OWNER_TOKEN"
    fi
    if [ -n "$HUB_KEY_VAL" ]; then
      printf 'HUB_KEY=%s\n' "$HUB_KEY_VAL"
    fi
    if [ -n "$CA_CERT" ]; then
      printf 'MCP_TUNNEL_CA_CERT=%s\n' "$CA_CERT"
    fi
  } > "$TMP_ENV"
  chmod 600 "$TMP_ENV"
  mv "$TMP_ENV" "$ENV_FILE"
}

setup_macos_service() {
  PLIST_DIR="${HOME}/Library/LaunchAgents"
  PLIST="${PLIST_DIR}/${LABEL}.plist"
  LOG_DIR="${STATE_DIR}/logs"
  if [ "$DRY_RUN" -eq 1 ]; then
    log "[dry-run] Would write LaunchAgent plist ${PLIST} and bootstrap via launchctl"
    return
  fi
  mkdir -p "$PLIST_DIR" "$LOG_DIR"
  cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>${LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/bash</string>
    <string>-c</string>
    <string>set -a; [ -f "${STATE_DIR}/agent.env" ] &amp;&amp; . "${STATE_DIR}/agent.env"; set +a; exec "${SYMLINK_PATH}"</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>${LOG_DIR}/agent.out.log</string>
  <key>StandardErrorPath</key><string>${LOG_DIR}/agent.err.log</string>
</dict>
</plist>
EOF
  launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null || true
  launchctl bootstrap "gui/$(id -u)" "$PLIST"
  log "macOS LaunchAgent installed and started: ${PLIST}"
}

setup_linux_service() {
  if [ "$(id -u)" -eq 0 ]; then
    UNIT="/etc/systemd/system/mcp-tunnel-agent.service"
    IS_USER=0
  else
    mkdir -p "${HOME}/.config/systemd/user"
    UNIT="${HOME}/.config/systemd/user/mcp-tunnel-agent.service"
    IS_USER=1
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    log "[dry-run] Would write systemd unit ${UNIT} and enable service"
    return
  fi
  cat > "$UNIT" <<EOF
[Unit]
Description=MCP Tunnel Host Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=${STATE_DIR}/agent.env
ExecStart=${SYMLINK_PATH}
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
EOF
  if [ "$IS_USER" -eq 0 ]; then
    systemctl daemon-reload
    systemctl enable --now mcp-tunnel-agent.service
    log "Linux system systemd service started: ${UNIT}"
  else
    systemctl --user daemon-reload || true
    systemctl --user enable --now mcp-tunnel-agent.service || true
    log "Linux user systemd service configured: ${UNIT}"
    log "Tip: to keep the user agent running after logout, run: sudo loginctl enable-linger $(id -un)"
  fi
}

install_agent() {
  detect_platform
  BIN_NAME="mcp-tunnel-agent-${OS}-${ARCH}"
  case "$RELEASE_BASE" in
    *github.com/*/releases)
      if [ "$VERSION" = "latest" ]; then
        BIN_URL="${RELEASE_BASE}/latest/download/${BIN_NAME}"
      else
        BIN_URL="${RELEASE_BASE}/download/${VERSION}/${BIN_NAME}"
      fi
      ;;
    *)
      BIN_URL="${RELEASE_BASE}/${VERSION}/${BIN_NAME}"
      ;;
  esac
  SHA_URL="${BIN_URL}.sha256"

  log "Installing mcp-tunnel-agent (${OS}/${ARCH}, version=${VERSION})"
  log "Gateway: ${GATEWAY_URL} | Agent ID: ${AGENT_ID}"

  run_cmd mkdir -p "${INSTALL_ROOT}/releases" "${BIN_DIR}" "${STATE_DIR}"

  STAMP="$(date +%Y%m%d%H%M%S)"
  STAGE_DIR="${INSTALL_ROOT}/tmp-${STAMP}"
  TARGET_BIN="${INSTALL_ROOT}/releases/mcp-tunnel-agent-${VERSION}-${STAMP}"

  if [ "$DRY_RUN" -eq 1 ]; then
    log "[dry-run] Would download ${BIN_URL} and verify ${SHA_URL}"
    log "[dry-run] Would atomically swap symlink ${SYMLINK_PATH} -> ${TARGET_BIN}"
    write_env_file
    if [ "$OS" = "darwin" ]; then setup_macos_service; else setup_linux_service; fi
    return
  fi

  mkdir -p "$STAGE_DIR"
  trap 'rm -rf "$STAGE_DIR"' EXIT

  log "Downloading ${BIN_URL}..."
  curl -fsSL "$BIN_URL" -o "${STAGE_DIR}/agent.bin"
  log "Downloading checksum ${SHA_URL}..."
  EXPECTED_SHA="$(curl -fsSL "$SHA_URL" | awk '{print $1}')"
  if [ -z "$EXPECTED_SHA" ]; then
    echo "Empty checksum file from ${SHA_URL}; aborting without touching existing installation." >&2
    exit 1
  fi
  verify_sha256 "${STAGE_DIR}/agent.bin" "$EXPECTED_SHA"

  chmod 755 "${STAGE_DIR}/agent.bin"
  mv "${STAGE_DIR}/agent.bin" "$TARGET_BIN"

  # Atomic symlink swap so failures never break an existing running binary.
  TMP_LINK="${SYMLINK_PATH}.new.$$"
  ln -s "$TARGET_BIN" "$TMP_LINK"
  mv -f "$TMP_LINK" "$SYMLINK_PATH"
  log "Atomically linked ${SYMLINK_PATH} -> ${TARGET_BIN}"

  write_env_file
  if [ "$OS" = "darwin" ]; then
    setup_macos_service
  else
    setup_linux_service
  fi
  log "Installation complete!"
}

if [ "$UNINSTALL" -eq 1 ]; then
  uninstall_agent
else
  install_agent
fi
