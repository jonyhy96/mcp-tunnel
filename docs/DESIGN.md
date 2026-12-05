# MCP Tunnel — Architecture & Design Specification

> Clean-Room Self-Hosted Unified MCP Reverse-Tunnel Gateway & Pluggable Host Agent

## 1. Design Goals

1. **Zero-Inbound Host Connectivity**: Agents establish outbound WebSocket connections (`wss://<gateway>/agent/ws`) with exponential backoff and ping/pong heartbeats. No public IP, port forwarding, or inbound firewall rules are required on target hosts.
2. **Zero External Go Dependencies**: Both `gateway` and `agent` compile as single static binaries using only the Go standard library (RFC 6455 WebSocket, Ed25519 JWT/OAuth 2.1, HTTP Streamable MCP, YAML frontmatter parser, LSP JSON-RPC client, embedded Web UI).
3. **Strong Security Boundaries**:
   - Connection-bound cryptographically random request IDs prevent cross-agent response spoofing.
   - Multi-tenant isolation via OAuth 2.1 owner binding, explicit sub-MCP group sharing, `HUB_KEY` (>=16 chars, erased from child process environment after load), and URL scope filters (`?agents=`, `?toolsets=`).
   - Server-side policy enforcement (`pkg/policy`) wraps every tool call, grouped dispatch, task creation, Code Mode execution, CLI invocation, and Skill read.
   - All secrets (tokens, AKs, HUB_KEYs, install codes) are redacted in logs and stored exclusively as SHA-256 hashes.
4. **Minimal Context Token Footprint**:
   - Sub-MCP toolsets are folded into group dispatch tools (`mcp_<group>`) paired with on-demand `describe_tools`, cutting `tools/list` schema overhead by 80%+.
   - `mcp_exec` (Code Mode) executes read-only Python/Node orchestration scripts directly on the host over a per-call Unix Domain Socket with hard read-only enforcement.
   - Pluggable output compression filters reduce noisy command output while preserving structured payloads.
5. **Reliable Long-Running Execution**:
   - Built-in `run_bash` supports synchronous execution and automatic/explicit async job offloading with lease renewal, incremental byte-offset polling, `tail_lines`, process-group `SIGKILL` cancellation, and on-disk orphan reconciliation.
   - Gateway MCP Tasks state machine upgrades slow tool calls (>8s default sync budget) into persisted background tasks (`tasks/get`, `tasks/result`, `tasks/cancel`) isolated by caller principal.

---

## 2. System Topology

```text
+-------------------------------------------------------------------+
| AI Clients (Claude Code / Cursor / Codex / Gemini CLI / Custom)   |
+---------------------------------+---------------------------------+
                                  | HTTPS (Streamable HTTP MCP)
                                  | /mcp | /mcp/v3 | /mcp/{ak}
                                  | OAuth 2.1 (Ed25519 JWT) or API Token
                                  v
+-------------------------------------------------------------------+
|                       MCP Tunnel Gateway                          |
|  +-------------+  +---------------+  +-------------------------+  |
|  | pkg/mcpauth |  |  pkg/policy   |  |  Web UI (//go:embed)    |  |
|  | OAuth 2.1   |  | Tool/Path/CLI |  |  /portal & /admin       |  |
|  | EdDSA JWKS  |  | Skill/MRTR    |  |  /install/agent.sh      |  |
|  +-------------+  +---------------+  +-------------------------+  |
|  +-------------------------------------------------------------+  |
|  | MCP Engine: 2025-03-26..2026-07-28 | Tool Grouping | Tasks  |  |
|  | SEP-2640 Skills | MRTR Gate | W3C Trace (SEP-414) | Audit   |  |
|  +-----------------------------+-------------------------------+  |
|                                | Reverse WebSocket Hub            |
|                                | wss://<gateway>/agent/ws         |
+--------------------------------+----------------------------------+
                ^                                  ^
                | Outbound WSS                     | Outbound WSS
+---------------+----------------+  +--------------+----------------+
|     Host Agent A (macOS)       |  |    Host Agent B (Linux)       |
|  - Persisted AK (~/.mcp-...)   |  |  - Persisted AK               |
|  - Bash Sync/Async Job Mgr     |  |  - File Tools + run_cli       |
|  - Code Mode UDS (mcp_exec)    |  |  - LSP Engine (gopls/pyright) |
|  - Local Skills Scanner        |  |  - Sub-MCP Mgr (stdio + HTTP) |
+--------------------------------+  +-------------------------------+
```

---

## 3. Package Responsibilities

| Package | Responsibility |
|---------|----------------|
| `pkg/protocol` | Pure-stdlib RFC 6455 WebSocket server/client, typed tunnel frames (`register`, `heartbeat`, `tool_call`, `tool_result`, `cancel`, `skill_list`, `skill_read`, `job_list`, `job_cancel`, `tools_refresh`), W3C `traceparent`/`tracestate` helpers, secret redaction utilities. |
| `pkg/policy` | Declarative JSON policy engine with per-`agent_id` & wildcard `*` rules: `allowed_tools`, `denied_tools`, `scope.allowed_paths`, `scope.blocked_paths`, `work_dir`, `allowed_skills`, `cli_allowlist`, `mrtr_rules`. |
| `pkg/skills` | SEP-2640 compliant recursive skill scanner (depth <= 4), YAML frontmatter parser (`>`/`|` block scalars), `skill://<agent>/<path>` URI resolver, strict path traversal & unpublished file guards. |
| `pkg/mcpauth` | Zero-dependency OAuth 2.1 + Ed25519 JWT (`typ: at+jwt`), RFC 9728/8414/7591/8707/9700/7009, pluggable `IdentityProvider` (`local`, `oidc`, `github`), short-lived delegation JWT minting. |
| `internal/gateway` | WS Hub with conn-bound random request IDs, Streamable HTTP MCP server (`2025-03-26` to `2026-07-28` `server/discover`), tool grouping + `describe_tools`, persisted MCP Tasks, MRTR elicitation gate, audit log, token/share/install-code stores. |
| `internal/agent` | Reconnecting WS client, sync/async bash job manager with pgid kill & restart orphan reconciliation, argv-only `run_cli`, atomic file tools, Code Mode (`mcp_exec`) UDS server with read-only hard guard, Sub-MCP stdio/HTTP manager, optional output filter, optional LSP engine (`code_navigate`/`code_diagnose`/`code_refactor`). |
| `internal/web` | `//go:embed` single-file `/portal` and `/admin` SPAs with HttpOnly cookies, Origin + CSRF header validation, strict XSS prevention (`data-*` + event delegation + HTML escaping). |

---

## 4. Milestone Plan

- **M1**: `pkg/protocol`, `pkg/policy`, core Gateway (`/mcp`, `/mcp/v3`, `/mcp/{ak}`, `/agent/ws`, `list_agents`, `HUB_KEY`), core Agent (`run_bash` sync/async job lifecycle + file tools), race-tested unit tests.
- **M2**: Sub-MCP hosting (`stdio` + HTTP), tool grouping + `describe_tools`, Code Mode (`mcp_exec` UDS read-only sandbox), controlled `run_cli`, output compression hook.
- **M3**: SEP-2640 Skills over MCP (`skills/list`, `skills/get`, `resources/read`, `resources/directory/read`, `list_skills`, `load_skill`), `2026-07-28` `server/discover`, persisted MCP Tasks, MRTR `input_required` confirmation gate, W3C Trace & audit log.
- **M4**: `pkg/mcpauth` (OAuth 2.1 + Ed25519 JWT + RFC 9728/8414/7591/7009 + OIDC/GitHub/Local IdP + delegation tokens), `/portal` & `/admin` embedded Web UI with CSRF/XSS protection.
- **M5**: LSP engine (`code_navigate`/`code_diagnose`/`code_refactor`), `install/agent.sh` (macOS Bash 3.2 LaunchAgent & Linux systemd), cross-compile `Makefile`, `Dockerfile`, `docker-compose.yml`, bilingual `README.md`, `scripts/e2e_smoke.py`.
