# MCP Tunnel Protocol & Extension Specification

## 1. Reverse WebSocket Tunnel (`pkg/protocol`)

Host agents dial outbound to `wss://<gateway>/agent/ws` using standard RFC 6455 WebSocket frames.

### Envelope
```json
{
  "type": "tool_call",
  "request_id": "32-char-random-hex",
  "traceparent": "00-<trace-id>-<span-id>-01",
  "tracestate": "",
  "ts": 1764770000000,
  "payload": {}
}
```

### Frame Types
| Direction | Type | Purpose |
|-----------|------|---------|
| Agent → Gateway | `register` | Advertises `agent_id`, persisted `agent_ak`, OS/arch, capabilities, tool definitions, skill summaries, optional `hub_key` / `owner_token`. |
| Gateway → Agent | `register_ack` | Confirms connection acceptance, assigns `conn_id` and heartbeat interval. |
| Bidirectional | `heartbeat` / `heartbeat_ack` | Periodic liveness + active async job count. |
| Agent → Gateway | `tools_update` | Pushes refreshed sub-MCP tools or skill manifests. |
| Gateway → Agent | `tool_call` / `cancel` | Connection-bound RPC invocation and cancellation. |
| Agent → Gateway | `tool_result` / `tool_chunk` | Tool execution output (including `inputRequired` MRTR passthrough). |
| Gateway ↔ Agent | `skill_list`, `skill_read`, `skill_result` | SEP-2640 Skills over MCP transport. |
| Gateway ↔ Agent | `job_list`, `job_cancel`, `job_result` | Admin UI host job inspection and SIGKILL termination. |

## 2. MCP Streamable HTTP Endpoints

- **Aggregated Hub**: `/mcp` and `/mcp/v3`
  - Exposes `list_agents` and auto-injects `agent_ak` into tool schemas.
  - Supports `?agents=ak1,ak2`, `?toolsets=core,github`, `?grouped=true|false`.
- **Direct Single-Agent**: `/mcp/{agent_ak}`
  - Routes directly to a specific host without requiring `agent_ak` in arguments.

### Protocol Versions & Headers
- Supported versions: `2025-03-26`, `2025-06-18`, `2025-11-25`, `2026-07-28`.
- Headers: `MCP-Protocol-Version`, `Mcp-Session-Id`, `Mcp-Method`, `Mcp-Name`, `traceparent`, `tracestate`.
- Stateless `2026-07-28` discovery: `server/discover` returns capabilities, endpoints, tools, and skills summary without requiring a prior `initialize` call.

## 3. Modern MCP Extensions

- **Tool Grouping + `describe_tools`**: Sub-MCP servers are folded into `mcp_<group>` dispatchers (`{tool, arguments}`) while `describe_tools({tool, group, query})` returns full JSON Schemas on demand.
- **Skills over MCP (SEP-2640)**: Declares `io.modelcontextprotocol/skills`; implements `skills/list`, `skills/get`, `resources/read`, `resources/directory/read` using `skill://<agent>/<path>` URIs, plus compatibility tools `list_skills` and `load_skill`.
- **MCP Tasks**: Calls exceeding the sync budget (default 8s) automatically return `CreateTaskResult` (`taskId`, `status: working`). Persisted on disk and queryable via `tasks/get`, `tasks/result`, `tasks/list`, `tasks/cancel`.
- **MRTR Confirmation Gate**: Returns `status: "input_required"` with a single-use `_mrtr_confirm_token` for destructive tools or custom regex rules, and passes through downstream sub-MCP `input_required` responses verbatim.
