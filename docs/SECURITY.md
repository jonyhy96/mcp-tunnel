# MCP Tunnel Security Model

## 1. Zero-Inbound Host Architecture
- Host agents only make outbound TLS WebSocket connections (`wss://<gateway>/agent/ws`).
- No listening ports, public IPs, or router port-forwarding rules are required on managed machines.

## 2. Cryptographic Agent Identity, Tunnel Isolation & Anti-Hijack
- **Identifier vs. Credential Separation (Ed25519 Challenge-Response)**:
  - Each host agent generates a persistent Ed25519 keypair in `~/.mcp-tunnel-agent/identity.pem` (mode `0600`). The private key never leaves the host and never appears in URLs, logs, or LLM context.
  - `agent_ak` is cryptographically derived as `hex(sha256(public_key)[:16])` (32-char lowercase hex).
  - Upon `/agent/ws` connection, Gateway immediately sends an `auth_challenge` with a fresh 192-bit random `nonce` and timestamp. The agent must sign `(agent_ak, nonce, ts)` with its Ed25519 private key.
  - Gateway verifies `DeriveAgentAK(public_key) == agent_ak` and the Ed25519 signature, preventing AK impersonation, replay, or connection hijacking even if `agent_ak` is leaked in `/mcp/{ak}` URLs or chat transcripts.
- **Persistent Binding & Revocation**:
  - Gateway persists `agent_ak -> (public_key, owner_sub, hub_key_hash, revoked)` in `<data-dir>/agent_registry.json`.
  - Cross-owner takeover attempts (registering a bound AK without matching credentials) are rejected without disrupting the live session.
  - Owners (`/portal`) and admins (`/admin`) can permanently revoke a compromised host's AK (`POST /api/portal/agents/revoke` or `/api/admin/agents/revoke`), immediately terminating its WS tunnel and blocking reconnects.
- **Connection-Bound Request IDs**: Every RPC generates a 128-bit cryptographically random `request_id` bound to the specific agent's `conn_id`. Any response arriving from a different agent connection is logged as a security violation and dropped without disturbing the pending call.
- **Multi-Tenant Visibility & `HUB_KEY` Boundaries**:
  - **OAuth / Portal Ownership (Recommended for Production)**: Agents registered with an Agent Owner Token are visible only to their owner (and admins), unless the owner explicitly shares specific sub-MCP tool groups. In `--auth-mode=oauth`, `/agent/ws` strictly requires authentication (`RequireAgentAuth=true`), and `HUB_KEY` alone cannot bypass OAuth/Portal caller authentication.
  - **`HUB_KEY` Self-Service Groups**: Keys must be >= 16 characters, passed via `X-Hub-Key` header only (never URL query strings), and scrubbed via `os.Unsetenv("HUB_KEY")` on agent startup. Note that in simple `token` mode, `HUB_KEY` acts as a shared symmetric group secret—if leaked, rotate it on all group members or migrate to OAuth 2.1 + Owner Tokens.

## 3. OAuth 2.1 & Token Cryptography (`pkg/mcpauth`)
- **EdDSA (Ed25519) Only**: Access tokens (`typ: at+jwt`) and short-lived Delegation Tokens (`typ: delegation+jwt`) are signed with Ed25519 and verified via public JWKS. HMAC (`HS*`) and `alg: none` are rejected unconditionally.
- **PKCE S256 Mandatory**: `plain` challenges are rejected.
- **RFC 8707 Resource Binding**: Tokens are strictly audience-bound to the canonical protected resource URI.
- **RFC 9700 Refresh Token Rotation & Reuse Detection**: Every refresh rotates the token. Replaying an already-used refresh token immediately revokes the entire token family (including active access tokens).
- **Hashed Token Storage**: Personal MCP Bearer Tokens, Agent Owner Tokens, session cookies, and one-time install codes are stored solely as SHA-256 hashes.

## 4. Server-Side Policy Enforcement (`pkg/policy`)
- Every tool invocation — including grouped inner tools (`mcp_<group>`), MCP Tasks, `run_cli`, `mcp_exec`, and SEP-2640 Skill reads — passes through server-side policy validation.
- Deny rules always override allow rules.
- `run_cli` executes `exec.CommandContext(ctx, argv[0], argv[1:]...)` directly without a shell and validates against `cli_allowlist`.

## 5. Code Mode (`mcp_exec`) Hard Read-Only Guard
- Scripts run over a per-invocation `0600` Unix Domain Socket.
- The UDS server unconditionally blocks:
  - Any tool not explicitly annotated `readOnlyHint: true`,
  - Any tool annotated `destructiveHint: true`,
  - All mutating built-ins (`run_bash`, `run_bash_cancel`, `write_file`, `str_replace`, `mcp_exec`, `code_refactor`),
  - Any tool returning MRTR `input_required`.
- Enforces strict `max_calls` and execution timeout (SIGKILLing the script's process group).

## 6. Skills Path & Web UI Hardening
- **SEP-2640 Skills**: Max scan depth 4; hidden dotfiles and symlinks escaping the skill root are excluded; reads are restricted strictly to the indexed manifest.
- **Portal & Admin Web UI**: `HttpOnly; SameSite=Lax` (+ `Secure` over HTTPS) cookies, same-origin `Origin` check + mandatory `X-MCP-Tunnel-CSRF` header on all writes, strict CSP, zero inline event handlers (`data-*` + event delegation + HTML escaping).
- **Log Redaction**: All tokens, AKs, HUB_KEYs, and install codes are masked via `protocol.RedactSecret`.
