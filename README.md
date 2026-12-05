# MCP Tunnel

**Self-Hosted Multi-Machine MCP Reverse-Tunnel Gateway & Smart Host Agent**

**English** | [简体中文](README.zh-CN.md)

[![CI](https://github.com/jonyhy96/mcp-tunnel/actions/workflows/ci.yml/badge.svg)](https://github.com/jonyhy96/mcp-tunnel/actions/workflows/ci.yml)
[![Release](https://github.com/jonyhy96/mcp-tunnel/actions/workflows/release.yml/badge.svg)](https://github.com/jonyhy96/mcp-tunnel/actions/workflows/release.yml)
[![Go](https://img.shields.io/badge/Go-1.22%2B%20%7C%201.24%2B-00ADD8?logo=go)](https://go.dev/)
[![Dependencies](https://img.shields.io/badge/Go%20Dependencies-Zero%20(stdlib%20only)-22c55e)](#repository-layout)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

---

## Architecture Topology

> **Configure your AI client once → Unified Public MCP Reverse-Tunnel Gateway → Connect to any device (Mac / Linux / Server) with pluggable nested Sub-MCPs.**

```mermaid
flowchart LR
    subgraph CLIENTS["1. AI Clients (Configure Once)"]
        AI["Claude Code / Cursor\nCodex / Gemini CLI"]
    end

    subgraph GATEWAY["2. MCP Tunnel Gateway (Unified Public Entry)"]
        GW["Unified MCP Gateway\n/mcp  |  /mcp/{ak}\nOAuth 2.1 · Policy · Tool Grouping\n/portal  &  /admin"]
    end

    subgraph DEVICES["3. Your Devices (Zero-Inbound Reverse Tunnel)"]
        direction TB
        subgraph MAC["macOS / Laptop"]
            A1["Host Agent"]
            S1["Built-in Tools & Skills\nBash · Files · LSP"]
            M1["Pluggable Sub-MCPs\nGitHub · Notion · Local HTTP"]
            A1 --- S1
            A1 --- M1
        end
        subgraph SRV["Linux Server / Private VPC"]
            A2["Host Agent"]
            S2["Built-in Tools & Skills\nBash · run_cli · Code Mode"]
            M2["Pluggable Sub-MCPs\nK8s · Postgres · Internal API"]
            A2 --- S2
            A2 --- M2
        end
    end

    AI <-->|"HTTPS Streamable MCP\n(OAuth 2.1 / Bearer Token)"| GW
    A1 ==>|"Outbound WSS\n(Ed25519 Auth)"| GW
    A2 ==>|"Outbound WSS\n(Ed25519 Auth)"| GW

    classDef client fill:#e0f2fe,stroke:#0284c7,stroke-width:2px,color:#0c4a6e
    classDef gateway fill:#ede9fe,stroke:#7c3aed,stroke-width:2px,color:#3b0764
    classDef agent fill:#dcfce7,stroke:#16a34a,stroke-width:2px,color:#14532d
    classDef nested fill:#fef3c7,stroke:#d97706,stroke-width:1.5px,stroke-dasharray:4 3,color:#78350f
    classDef builtin fill:#f1f5f9,stroke:#64748b,stroke-width:1.5px,color:#1e293b

    class AI client
    class GW gateway
    class A1,A2 agent
    class S1,S2 builtin
    class M1,M2 nested
```

**Why MCP Tunnel?**
- **Configure Once**: Point any MCP client (Claude Code, Cursor, Codex, Gemini CLI) to a single gateway URL (`/mcp`). Never reconfigure clients when adding machines or local MCP servers.
- **Any Device Behind NAT**: Managed hosts (macOS, Linux desktops, private VPC servers) establish **outbound-only WSS tunnels** — zero public IPs, zero port forwarding, zero inbound firewall rules.
- **Pluggable Nested MCPs**: Add or remove local `stdio` / `HTTP` sub-MCP servers in `~/.mcp-tunnel-agent/mcp_servers.json` on any device. The gateway auto-discovers and folds them into compact group dispatchers (`mcp_<group>`) on the fly.
- **Zero External Go Dependencies**: Both `mcp-tunnel-gateway` and `mcp-tunnel-agent` compile as ~6 MB static single binaries using only the Go standard library.

---

## Supported Authentication Modes

MCP Tunnel separates **Caller Authentication** (AI Clients & Web UI → Gateway) from **Host Agent Authentication** (Target Host Agent → `/agent/ws`).

### 1. Caller Authentication Matrix

| Mode | Configuration | Recommended For | Key Properties |
|---|---|---|---|
| **OAuth 2.1 Strict Mode** *(Recommended)* | `--auth-mode=oauth`<br>`--idp=oidc\|github\|local` | **Production & Multi-Tenant** | Pure-stdlib RFC 9728 / 8414 / 7591 / 8707 / 9700 / 7009; mandatory PKCE `S256`; **Ed25519 (EdDSA) JWT** (`typ: at+jwt`, HMAC rejected); Refresh Token rotation + replay family revocation; persisted `<data-dir>/oauth_state.json`; end-to-end **Delegation JWT** (`typ: delegation+jwt`) forwarded to HTTP sub-MCPs; single-callback (`/oauth/callback`) Portal SSO with Login CSRF guard. |
| **Portal Personal MCP Token** | Issued in `/portal`<br>`Authorization: Bearer mcpt_...` | **Headless CLIs & Scripts** | Stored exclusively as **SHA-256 hash** (plaintext shown once at creation); bound to user `sub` for host ownership & sub-MCP group sharing; revocable anytime in `/portal`. Works in both `oauth` and `token` modes. |
| **Simple API Token Mode** | `--auth-mode=token`<br>`--api-token=<secret>` | **Quick Personal Self-Hosting** | Constant-time Bearer check (`subtle.ConstantTimeCompare`); optional `--admin-token`; zero IdP setup required. |
| **`HUB_KEY` Grouping** | Agent env `HUB_KEY` (>=16 chars)<br>Header `X-Hub-Key` | **Lightweight Personal Multi-Host Pools** | Agent scrubs `HUB_KEY` via `os.Unsetenv("HUB_KEY")` on startup so child processes never inherit it; Gateway stores SHA-256 hash only; accepted via `X-Hub-Key` header only (never URL query params). **Disabled as standalone auth in `--auth-mode=oauth`.** |

### 2. Host Agent Authentication (Anti-Hijack)

| Layer | Mechanism | Protection |
|---|---|---|
| **Ed25519 Challenge-Response** *(Always On)* | Each agent persists an Ed25519 keypair in `~/.mcp-tunnel-agent/identity.pem` (`0600`); `agent_ak = hex(sha256(pubKey)[:16])`. Gateway issues a fresh 192-bit `auth_challenge` nonce upon `/agent/ws` connect; Agent signs `(agent_ak, nonce, ts)`. | `agent_ak` is strictly a **public routing ID** (safe in `/mcp/{ak}`, `list_agents`, and LLM context). Even if `agent_ak` leaks, an attacker without the host's private key **cannot impersonate, replay, or hijack** the connection. |
| **Owner Binding & One-Click Revocation** | `--owner-token` / `MCP_TUNNEL_OWNER_TOKEN` (from `/portal` or 30-min one-time install code); persisted in `<data-dir>/agent_registry.json`. Enforced via `--require-agent-auth` (auto-enabled in `--auth-mode=oauth`). | Binds hosts to owner accounts (`OwnerSub`), blocks cross-owner takeovers, and enables instant permanent AK revocation in `/portal` or `/admin`. |

---

## Key Features

- **Reverse WS Hub & Multi-Mode Routing**: Aggregated `/mcp` & `/mcp/v3` (`list_agents` + auto-injected `agent_ak`), direct `/mcp/{ak}`, `?agents=` & `?toolsets=` scoping, connection-bound random request IDs.
- **Modern MCP Protocol**: Streamable HTTP `2025-03-26` through `2026-07-28` (stateless `server/discover`), **SEP-2640 Skills over MCP** (`skill://<agent>/<path>`, depth <= 4, YAML frontmatter `>`/`|` scalars, traversal/symlink guards + `list_skills`/`load_skill`), persisted **MCP Tasks** (>8s sync budget auto-promotion + cancellation), **MRTR** human confirmation gate (`input_required` + downstream passthrough), and **W3C Trace Context (SEP-414)** audit logging.
- **Context Optimization & Host Tools**:
  - **Tool Grouping + `describe_tools`**: Collapses sub-MCP servers into `mcp_<group>` dispatchers + on-demand full JSON Schema lookup (80%+ token reduction).
  - **Code Mode (`mcp_exec`)**: Runs read-only Python/Node orchestration scripts over a per-call `0600` Unix Domain Socket (`mcp.list_tools`, `mcp.call`, concurrent `mcp.call_many`) with hard UDS-side blocking of write/destructive/MRTR tools.
  - **Built-in Host Tools**: Sync/async `run_bash` job manager (lease renewal, incremental `offset`/`tail_lines`, process-group `SIGKILL`, restart orphan reconciliation), shell-free allowlisted `run_cli`, atomic permission-preserving file tools (`list_files`, `read_file`, `write_file`, `str_replace`), optional LSP semantic engine (`code_navigate`, `code_diagnose`, `code_refactor` for Go/TS/Python with cold-start timeout budget), and pluggable output denoiser (`builtin` / `rtk`).
- **Embedded Web UI & Installer**: `//go:embed` `/portal` and `/admin` SPAs (zero frontend build deps, HttpOnly cookies, Origin + CSRF header checks, CSP, zero inline JS handlers) and macOS Bash 3.2 LaunchAgent / Linux systemd `install/agent.sh` (SHA-256 verification + atomic symlink swap).

---

## Quick Start

### Option 1: Out-of-the-Box Docker Image (GHCR)

Multi-arch (`linux/amd64`, `linux/arm64`) gateway images are published automatically on every release:

```bash
docker run -d --name mcp-tunnel-gateway \
  -p 8080:8080 \
  -v mcp_tunnel_data:/data \
  -e MCP_TUNNEL_PUBLIC_URL="https://mcp.example.com" \
  -e MCP_TUNNEL_AUTH_MODE="oauth" \
  -e MCP_TUNNEL_IDP="local" \
  -e MCP_TUNNEL_ADMIN_USER="admin" \
  -e MCP_TUNNEL_ADMIN_PASSWORD="replace-with-strong-password" \
  ghcr.io/jonyhy96/mcp-tunnel-gateway:latest
```

Or use [docker-compose.yml](docker-compose.yml):

```bash
docker compose up -d
```

### Option 2: Production OAuth 2.1 with OIDC or GitHub

Configure a single callback URL in your IdP: `https://mcp.example.com/oauth/callback`.

```bash
# Generic OIDC (Google / Keycloak / Authentik / Dex / Okta)
mcp-tunnel-gateway \
  --listen :8080 \
  --public-url https://mcp.example.com \
  --data-dir /var/lib/mcp-tunnel \
  --auth-mode oauth \
  --idp oidc \
  --oidc-issuer https://idp.example.com/realms/main \
  --oidc-client-id your-client-id \
  --oidc-client-secret your-client-secret \
  --admin-identities admin@example.com

# GitHub OAuth
mcp-tunnel-gateway \
  --listen :8080 \
  --public-url https://mcp.example.com \
  --data-dir /var/lib/mcp-tunnel \
  --auth-mode oauth \
  --idp github \
  --github-client-id your-gh-client-id \
  --github-client-secret your-gh-client-secret \
  --admin-identities your-github-login
```

### Option 3: Connect a Host Agent

Sign in to `https://mcp.example.com/portal`, generate a 30-minute one-time install command, and run it on your Mac or Linux host:

```bash
curl -fsSL "https://mcp.example.com/install/agent.sh?code=inst_..." | bash
```

Or build from source & run the full 9-part E2E loopback test suite:

```bash
make all   # go vet + go test -race + static build
make e2e   # full M1-M5 live binary end-to-end test
make cross # cross-compile linux/darwin (amd64/arm64) + SHA-256 checksums
```

---

## Documentation

- [docs/DESIGN.md](docs/DESIGN.md) — Architecture & design overview
- [docs/QUICKSTART.md](docs/QUICKSTART.md) — Detailed setup & client configuration guide
- [docs/PROTOCOL.md](docs/PROTOCOL.md) — Reverse WS tunnel & MCP extensions specification
- [docs/SECURITY.md](docs/SECURITY.md) — Threat model, Ed25519 identity, OAuth 2.1, policy & sandbox invariants

## Repository Layout

```text
mcp-tunnel/
├── .github/workflows/    # CI (vet, race tests, E2E, Docker build) & Release (multi-arch binaries + GHCR)
├── cmd/
│   ├── gateway/          # Public MCP Gateway binary
│   └── agent/            # Host Agent binary
├── pkg/
│   ├── mcpauth/          # Zero-dep OAuth 2.1 / Ed25519 JWT / RFC 9728/8414/7591/7009 / IdPs / Persisted State
│   ├── protocol/         # Zero-dep RFC 6455 WS + Ed25519 challenge-response + frames + W3C trace + redaction
│   ├── policy/           # Server-side policy engine (tools, paths, skills, CLI allowlist, MRTR)
│   └── skills/           # SEP-2640 Skills scanner, YAML frontmatter parser & manifest guard
├── internal/
│   ├── gateway/          # Core Streamable HTTP MCP Server, tool grouping + describe_tools, MRTR gate
│   │   ├── hub/          # Reverse WS Hub, Ed25519 challenge-response, anti-hijack registry, isolation
│   │   ├── tasks/        # Persisted MCP Tasks state machine (sync budget promotion, cancellation)
│   │   ├── extensions/   # 2026-07-28 server/discover, SEP-2640 skills/resources, tasks/* handlers
│   │   ├── audit/        # W3C Trace structured audit ring buffer & JSONL store
│   │   └── controlplane/ # /portal & /admin APIs, SSO login, hashed tokens, group sharing, /install/agent.sh
│   ├── agent/            # Reverse WS client, HUB_KEY scrubbing, tool registry & dispatch
│   │   ├── ak/           # Persistent Ed25519 identity.pem & derived agent_ak
│   │   ├── bash/         # Sync/async Bash Job Manager (lease, pgid SIGKILL, orphan reconcile) & output filter
│   │   ├── files/        # Scoped atomic file tools (list_files, read_file, write_file, str_replace)
│   │   ├── cli/          # Controlled argv-only read-only run_cli executor
│   │   ├── codemode/     # Code Mode (mcp_exec) isolated UDS server, Python/Node runtimes, read-only guard
│   │   ├── submcp/       # Local Sub-MCP host manager (stdio auto-restart + HTTP delegation/trace)
│   │   ├── skills/       # Local SEP-2640 skill provider & list_skills/load_skill compatibility tools
│   │   └── lsp/          # LSP JSON-RPC engine (code_navigate, code_diagnose, code_refactor, cold-start budget)
│   └── web/              # //go:embed /portal & /admin SPAs
├── install/agent.sh      # macOS Bash 3.2 LaunchAgent & Linux systemd installer
├── scripts/e2e_smoke.py  # Full M1-M5 live end-to-end loopback test suite
├── Dockerfile            # Multi-arch buildx Dockerfile
├── docker-compose.yml    # Ready-to-run GHCR Compose stack
├── Makefile
└── LICENSE
```
