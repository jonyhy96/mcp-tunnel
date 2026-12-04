# MCP Tunnel

**Self-Hosted Multi-Machine MCP Control Plane + Smart Host Agent**  
**自托管、多机反向隧道 MCP 网关与智能宿主机 Agent 平台**

[![Go](https://img.shields.io/badge/Go-1.22%2B%20%7C%201.24%2B-00ADD8?logo=go)](https://go.dev/)
[![Dependencies](https://img.shields.io/badge/Go%20Dependencies-Zero%20(stdlib%20only)-22c55e)](#architecture-topology--系统拓扑图)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

---

## Architecture Topology / 系统拓扑图

> **One-time AI client setup → Unified MCP Reverse-Tunnel Gateway → Connect to any device (Mac / Linux / Server) with pluggable nested Sub-MCPs.**  
> **一次配置 AI 客户端 → 统一公网 MCP 内网穿透网关 → 直连你的 Mac / 服务器 / 任意终端设备，并随时热插拔嵌套本地 Sub-MCP 与 Skills。**

```mermaid
flowchart LR
    subgraph CLIENTS["1. AI Clients (一次配置)"]
        AI["Claude Code / Cursor\nCodex / Gemini CLI"]
    end

    subgraph GATEWAY["2. MCP Tunnel Gateway (公网统一网关)"]
        GW["Unified MCP Entry\n/mcp  |  /mcp/{ak}\nOAuth 2.1 · Policy · Tool Grouping\n/portal  &  /admin"]
    end

    subgraph DEVICES["3. Your Devices (任意终端 · 零入站内网穿透)"]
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

**Why this matters / 核心价值：**
- **Configure Once / 一次配置**：AI 客户端只需配置一个网关地址（`/mcp`），无需为每台机器或每个新 MCP 反复改客户端配置。
- **Any Device Behind NAT / 任意终端穿透**：Mac、个人电脑、内网 Linux 服务器均只需运行轻量的 `mcp-tunnel-agent` 发起出站 WSS，无需公网 IP 或端口映射。
- **Pluggable Nested MCP / 嵌套 MCP 随插随拔**：在任意设备的 `mcp_servers.json` 中增删本地 `stdio` / `HTTP` sub-MCP，网关自动发现并按组折叠暴露，客户端即刻可用。

---

## Supported Authentication Modes / 支持的认证方式

MCP Tunnel separates **Caller Authentication** (AI Clients & Web UI → Gateway) from **Host Agent Authentication** (Target Host Agent → `/agent/ws`).

### 1. Caller Authentication Matrix / 调用侧认证方式对比

| Mode / 认证方式 | Flag / Header | Security Level & Best For / 安全级别与适用场景 | Key Properties / 核心特性 |
|---|---|---|---|
| **OAuth 2.1 Strict Mode** *(Recommended)*<br>标准 OAuth 2.1 严格模式 | `--auth-mode=oauth`<br>`--idp=oidc\|github\|local` | **Production & Multi-Tenant**<br>生产环境 / 团队多人共用 | Pure-stdlib RFC 9728 / 8414 / 7591 / 8707 / 9700 / 7009; mandatory PKCE `S256`; **Ed25519 (EdDSA) JWT** (`typ: at+jwt`, HMAC rejected); Refresh Token rotation + replay family revocation; persisted `<data-dir>/oauth_state.json`; end-to-end **Delegation JWT** (`typ: delegation+jwt`) forwarded to HTTP sub-MCPs; single-callback (`/oauth/callback`) Portal SSO with Login CSRF protection. |
| **Portal Personal MCP Bearer Token**<br>门户个人 MCP 令牌 | Issued in `/portal`<br>`Authorization: Bearer mcpt_...` | **Headless Scripts & CLI Clients**<br>不支持浏览器 OAuth 的客户端或自动化脚本 | Stored exclusively as **SHA-256 hash** (plaintext shown once at creation); bound to user `sub` for agent ownership & sub-MCP group sharing; revocable anytime in `/portal`. Works in both `oauth` and `token` modes. |
| **Simple API Token Mode**<br>简易静态 API Token 模式 | `--auth-mode=token`<br>`--api-token=<secret>` | **Quick Personal Self-Hosting**<br>个人快速部署 | Constant-time Bearer verification (`subtle.ConstantTimeCompare`); optional `--admin-token` for admin privileges; zero IdP setup required. |
| **`HUB_KEY` Self-Service Grouping**<br>`HUB_KEY` 自助分组模式 | Agent env `HUB_KEY` (>=16 chars)<br>Client header `X-Hub-Key` | **Lightweight Personal Multi-Host Isolation**<br>个人轻量多机分组（不建议多人生产替代 OAuth） | Agent reads `HUB_KEY` on startup and immediately calls `os.Unsetenv("HUB_KEY")` so child processes never inherit it; Gateway stores SHA-256 hash only; accepted via `X-Hub-Key` header only (never URL query strings). **Disabled as standalone auth in `--auth-mode=oauth`.** |

### 2. Host Agent Authentication / 宿主机 Agent 接入认证（防 AK 泄露劫持）

| Layer / 层次 | Mechanism / 机制 | Protection / 防护效果 |
|---|---|---|
| **Cryptographic Host Identity (Always On)**<br>非对称公私钥挑战-响应（始终强制开启） | Agent persists an **Ed25519 keypair** in `~/.mcp-tunnel-agent/identity.pem` (`0600`); `agent_ak = hex(sha256(pubKey)[:16])`. Gateway sends a fresh 192-bit `auth_challenge` nonce upon `/agent/ws` connect; Agent signs `(agent_ak, nonce, ts)`. | `agent_ak` is purely a **public routing ID** (safe in `/mcp/{ak}`, `list_agents`, and LLM context). Even if `agent_ak` leaks, an attacker without the host's private key **cannot impersonate, replay, or hijack** the connection. |
| **Owner Token Binding & Anti-Takeover**<br>属主令牌绑定与防顶号 | `--owner-token` / `MCP_TUNNEL_OWNER_TOKEN` (minted in `/portal` or via 30-min one-time install code); persisted in `<data-dir>/agent_registry.json`. Enabled strictly via `--require-agent-auth` (auto-enabled in `--auth-mode=oauth`). | Binds each host to its owner account (`OwnerSub`), prevents cross-owner takeover of live/persisted AKs, and supports **one-click permanent AK revocation** (`POST /api/portal/agents/revoke` or `/api/admin/agents/revoke`). |

---

## English Overview

**MCP Tunnel** connects any cloud or local AI client (Claude Code, Cursor, Codex, Gemini CLI, or custom MCP clients) to multiple hosts behind NAT/firewalls through **one public Streamable HTTP MCP gateway**.

Host agents initiate **outbound-only WebSocket tunnels** (`wss://<gateway>/agent/ws`) — no public IP, no port forwarding, and no inbound firewall rules required. Both `mcp-tunnel-gateway` and `mcp-tunnel-agent` compile as **zero-external-dependency single static Go binaries**.

### Key Features

- **Zero-Inbound Reverse WS Hub & Multi-Mode Routing**
  - Outbound WSS with exponential backoff, heartbeat keepalive, Ed25519 challenge-response identity (`~/.mcp-tunnel-agent/identity.pem`), and persistent Agent AK (`~/.mcp-tunnel-agent/ak`).
  - Cryptographically random, connection-bound request IDs eliminate cross-agent response spoofing.
  - Aggregated hub endpoints (`/mcp`, `/mcp/v3` with `list_agents` & auto-injected `agent_ak`) + direct single-host endpoint (`/mcp/{ak}`).
  - Multi-tenant isolation via OAuth 2.1 ownership, per-agent sub-MCP group sharing, `HUB_KEY`, and URL filters (`?agents=`, `?toolsets=`).
- **Modern MCP Protocol & Standards**
  - Streamable HTTP compatibility for `2025-03-26`, `2025-06-18`, `2025-11-25`, and `2026-07-28` (stateless `server/discover` & protocol headers).
  - **Pure-stdlib OAuth 2.1 (`pkg/mcpauth`)**: RFC 9728 / 8414 / 7591 / 8707 / 9700 / 7009, Ed25519 JWTs, pluggable IdP (`oidc` / `github` / `local`), persisted OAuth state, single-callback Portal SSO, and short-lived end-to-end **Delegation Tokens**.
  - **SEP-2640 Skills over MCP**: `io.modelcontextprotocol/skills`, `skills/list`, `skills/get`, `resources/read`, `resources/directory/read`, `skill://<agent>/<path>` URIs, YAML frontmatter (`>`/`|` block scalars), depth <= 4 & symlink/traversal guards, plus `list_skills`/`load_skill` compatibility tools.
  - **Persisted MCP Tasks**: Automatic promotion from sync calls (>8s default budget) into persisted background tasks (`tasks/get`, `tasks/result`, `tasks/list`, `tasks/cancel`) isolated per caller.
  - **MRTR Human Confirmation Gate**: `input_required` elicitation triggered by `destructiveHint: true` or regex command rules, plus verbatim downstream sub-MCP passthrough.
  - **W3C Trace Context (SEP-414)**: `traceparent` / `tracestate` propagated Gateway → Agent → Sub-MCP → Audit Log.
- **Context Token Optimization & Smart Host Tools**
  - **Tool Grouping + `describe_tools`**: Collapses sub-MCP servers into `mcp_<group>` dispatchers + on-demand full schema retrieval (80%+ context reduction).
  - **Code Mode (`mcp_exec`)**: Runs read-only Python/Node orchestration scripts over a per-call `0600` Unix Domain Socket (`mcp.list_tools`, `mcp.call`, concurrent `mcp.call_many`) with hard UDS-side blocking of write/destructive/MRTR tools.
  - **Host Tools**: Sync/async `run_bash` job manager (lease renewal, incremental `offset`/`tail_lines`, process-group `SIGKILL`, restart orphan reconciliation), shell-free allowlisted `run_cli`, atomic permission-preserving file tools (`list_files`, `read_file`, `write_file`, `str_replace`), optional LSP semantic engine (`code_navigate`, `code_diagnose`, `code_refactor` for Go/TS/Python with cold-start timeout budget), and pluggable output denoiser (`builtin` / `rtk`).
  - **Local Sub-MCP Hosting**: Bridges `~/.mcp-tunnel-agent/mcp_servers.json` (`stdio` with crash auto-restart + `http` with delegation token & trace forwarding).
- **Embedded Web UI & One-Click Deployment**
  - `//go:embed` `/portal` (Local or OIDC/GitHub SSO login, hashed token issuance/revocation, agent status & AK revocation, sub-MCP group sharing, 30-min one-time install codes) and `/admin` (live policy hot-reload, agent/job/task monitor with SIGKILL cancel, W3C Trace audit explorer).
  - Hardened with `HttpOnly; SameSite=Lax` (+ `Secure`) cookies, same-origin + `X-MCP-Tunnel-CSRF` checks, CSP, and zero inline JS handlers.
  - `install/agent.sh`: macOS Bash 3.2 LaunchAgent & Linux systemd installer with `--dry-run`, `--uninstall [--purge]`, mandatory SHA-256 verification, and atomic symlink swap.

---

## 中文简介

**MCP Tunnel** 是一套完全洁净室实现、零外部 Go 依赖的自托管多机反向隧道 MCP 网关与宿主机 Agent 平台。

- **零入站反向隧道与 Ed25519 防劫持**：宿主机 Agent 仅需发起出站 `wss://<gateway>/agent/ws` 连接，通过本地持久化的 **Ed25519 密钥对**完成挑战-响应认证（`agent_ak` 仅作为公钥指纹路由 ID，泄露也无法冒充或顶号），支持指数退避重连、连接绑定防伪造请求 ID 与一键吊销 AK。
- **多模式路由与严格隔离**：支持 `/mcp`、`/mcp/v3` 聚合多机入口（内置 `list_agents` 与自动注入 `agent_ak`）和 `/mcp/{ak}` 单机直连入口；支持 OAuth 用户所有权、按 sub-MCP 分组精细共享、`HUB_KEY` 自助分组（>=16 字符，启动后自动从子进程环境变量擦除，仅限 `X-Hub-Key` 请求头）及 `?agents=` / `?toolsets=` 范围收窄。
- **上下文极简与高阶能力**：
  - **工具分组折叠 + `describe_tools`**：大幅压缩 `tools/list` Token 占用，按需展开完整 JSON Schema。
  - **Code Mode (`mcp_exec`)**：通过每次调用隔离的 Unix Domain Socket 运行本地 Python/Node 只读编排脚本（支持 `mcp.call_many` 并发聚合），服务端硬拦截所有写操作、破坏性及需人工确认的工具。
  - **完整宿主机工具集**：同步/异步 `run_bash` 作业系统（租约续期、增量 `offset`/`tail_lines`、进程组 `SIGKILL`、重启孤儿对账）、无 Shell 白名单 `run_cli`、原子权限保留文件工具、可选 LSP 代码语义引擎（`code_navigate`/`code_diagnose`/`code_refactor`）与可插拔输出降噪钩子。
- **现代 MCP 扩展与纯标准库 OAuth 2.1**：
  - 支持 `2025-03-26` ~ `2026-07-28`（含无状态 `server/discover`）、SEP-2640 Skills over MCP（`skill://<agent>/<path>`）、持久化 MCP Tasks、MRTR 人工确认门（`input_required`）与 W3C `traceparent` 链路审计。
  - `pkg/mcpauth` 纯 Go 标准库实现 OAuth 2.1 + Ed25519 JWT + 状态持久化（`oauth_state.json`）+ RFC 9728/8414/7591/8707/9700/7009 + 可插拔 IdP（`local`/`oidc`/`github`）+ 单回调 `/oauth/callback` Portal SSO + 端到端委托令牌。
- **内嵌 Web 管理台与一键部署**：`//go:embed` 内嵌 `/portal` 自助门户与 `/admin` 控制台（零前端构建依赖、严格防 XSS/CSRF），配套兼容 macOS Bash 3.2 LaunchAgent 与 Linux systemd 的 `install/agent.sh`。

---

## Quick Start / 快速开始

```bash
# 1. Vet, race-test, and build both single static binaries
make all

# 2. Run the full 9-part end-to-end loopback smoke suite (M1 - M5)
make e2e

# 3. Cross-compile release artifacts + SHA-256 checksums for Linux & macOS (amd64/arm64)
make cross
```

### Example: Production Strict OAuth 2.1 with OIDC / GitHub

```bash
# OIDC (Google / Keycloak / Authentik / Dex / Okta)
# Callback URL to configure in IdP: https://mcp.example.com/oauth/callback
./bin/mcp-tunnel-gateway \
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
# Callback URL to configure in GitHub OAuth App: https://mcp.example.com/oauth/callback
./bin/mcp-tunnel-gateway \
  --listen :8080 \
  --public-url https://mcp.example.com \
  --data-dir /var/lib/mcp-tunnel \
  --auth-mode oauth \
  --idp github \
  --github-client-id your-gh-client-id \
  --github-client-secret your-gh-client-secret \
  --admin-identities your-github-login
```

See detailed documentation:
- [docs/DESIGN.md](docs/DESIGN.md) — Architecture & component overview
- [docs/QUICKSTART.md](docs/QUICKSTART.md) — Deployment & client setup guide
- [docs/PROTOCOL.md](docs/PROTOCOL.md) — Tunnel frames & MCP extensions spec
- [docs/SECURITY.md](docs/SECURITY.md) — Threat model, Ed25519 identity, OAuth 2.1, policy & sandbox invariants

## Repository Layout

```text
mcp-tunnel/
├── cmd/
│   ├── gateway/          # Public MCP Gateway binary
│   └── agent/            # Host Agent binary
├── pkg/
│   ├── mcpauth/          # Zero-dep OAuth 2.1 / Ed25519 JWT / RFC 9728/8414/7591/7009 / IdPs / Persisted State
│   ├── protocol/         # Zero-dep RFC 6455 WS + Ed25519 challenge-response + frames + W3C trace + redaction
│   ├── policy/           # Server-side policy engine (tools, paths, skills, CLI allowlist, MRTR)
│   └── skills/           # SEP-2640 Skills scanner, YAML frontmatter parser & manifest guard
├── internal/
│   ├── gateway/          # Core MCP Streamable HTTP Server, tool grouping + describe_tools, MRTR gate
│   │   ├── hub/          # Reverse WS Hub, Ed25519 challenge-response, anti-hijack registry, visibility isolation
│   │   ├── tasks/        # Persisted MCP Tasks state machine (sync budget promotion, cancellation, isolation)
│   │   ├── extensions/   # 2026-07-28 server/discover, SEP-2640 skills/resources, tasks/* handlers
│   │   ├── audit/        # W3C Trace structured audit ring buffer & JSONL store
│   │   └── controlplane/ # /portal & /admin APIs, SSO login, hashed token store, group sharing, /install/agent.sh
│   ├── agent/            # Reverse WS client, HUB_KEY scrubbing, tool registry & dispatch
│   │   ├── ak/           # Persistent Ed25519 identity.pem & derived agent_ak
│   │   ├── bash/         # Sync/async Bash Job Manager (lease, pgid SIGKILL, orphan reconcile) & output filter
│   │   ├── files/        # Scoped atomic file tools (list_files, read_file, write_file, str_replace)
│   │   ├── cli/          # Controlled argv-only read-only run_cli executor
│   │   ├── codemode/     # Code Mode (mcp_exec) isolated UDS server, Python/Node runtimes, read-only hard guard
│   │   ├── submcp/       # Local Sub-MCP host manager (stdio auto-restart + HTTP delegation/trace)
│   │   ├── skills/       # Local SEP-2640 skill provider & list_skills/load_skill compatibility tools
│   │   └── lsp/          # LSP JSON-RPC engine (code_navigate, code_diagnose, code_refactor, cold-start budget)
│   └── web/              # //go:embed /portal & /admin SPAs
├── install/
│   └── agent.sh          # macOS Bash 3.2 LaunchAgent & Linux systemd installer
├── scripts/
│   └── e2e_smoke.py      # Full M1-M5 end-to-end loopback verification script
├── docs/                 # DESIGN.md, PROTOCOL.md, SECURITY.md, QUICKSTART.md
├── Dockerfile
├── docker-compose.yml
├── Makefile
└── LICENSE
```
