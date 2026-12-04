# MCP Tunnel Quickstart

## 1. Build Locally (Zero External Dependencies)
```bash
make all
# Produces ./bin/mcp-tunnel-gateway and ./bin/mcp-tunnel-agent
```

## 2. Start the Gateway
### Quick Personal Mode (API Token + Local Portal/Admin)
```bash
./bin/mcp-tunnel-gateway \
  --listen :8080 \
  --public-url http://127.0.0.1:8080 \
  --api-token my-secret-api-token \
  --admin-user admin \
  --admin-password my-admin-password
```

### Strict OAuth 2.1 Mode (OIDC / GitHub / Local)
```bash
./bin/mcp-tunnel-gateway \
  --listen :8080 \
  --public-url https://mcp.example.com \
  --auth-mode oauth \
  --idp oidc \
  --oidc-issuer https://idp.example.com \
  --oidc-client-id your-client-id \
  --oidc-client-secret your-client-secret \
  --admin-identities ops@example.com
```

### Docker Compose
```bash
docker compose up -d
```

## 3. Connect a Host Agent
```bash
./bin/mcp-tunnel-agent \
  --gateway ws://127.0.0.1:8080/agent/ws \
  --agent-id my-workstation \
  --skill-dirs ~/.mcp-skills \
  --enable-lsp
```

Or generate a 30-minute one-time install command from `/portal`:
```bash
curl -fsSL "https://mcp.example.com/install/agent.sh?code=inst_..." | bash
```

## 4. Configure Local Sub-MCP Servers (`~/.mcp-tunnel-agent/mcp_servers.json`)
```json
{
  "mcpServers": {
    "filesystem-ro": {
      "transport": "stdio",
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-everything"]
    },
    "internal-api": {
      "transport": "http",
      "url": "http://127.0.0.1:9001/mcp"
    }
  }
}
```

## 5. Connect Any MCP Client
- **Aggregated multi-host endpoint**: `https://mcp.example.com/mcp` (or `/mcp/v3`)
- **Single-host direct endpoint**: `https://mcp.example.com/mcp/<agent_ak>`
- **Scoped subset**: `https://mcp.example.com/mcp?agents=<ak1>,<ak2>&toolsets=core,github`

## 6. Run End-to-End Smoke Verification
```bash
make e2e
```
