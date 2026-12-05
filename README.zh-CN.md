# MCP Tunnel

**自托管、多机反向隧道 MCP 统一网关与智能宿主机 Agent 平台**

[English](README.md) | **简体中文**

[![CI](https://github.com/jonyhy96/mcp-tunnel/actions/workflows/ci.yml/badge.svg)](https://github.com/jonyhy96/mcp-tunnel/actions/workflows/ci.yml)
[![Release](https://github.com/jonyhy96/mcp-tunnel/actions/workflows/release.yml/badge.svg)](https://github.com/jonyhy96/mcp-tunnel/actions/workflows/release.yml)
[![Go](https://img.shields.io/badge/Go-1.22%2B%20%7C%201.24%2B-00ADD8?logo=go)](https://go.dev/)
[![Dependencies](https://img.shields.io/badge/Go%20Dependencies-Zero%20(stdlib%20only)-22c55e)](#仓库目录结构)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

---

## 系统拓扑图

> **一次配置 AI 客户端 → 统一公网 MCP 内网穿透网关 → 直连你的 Mac / 服务器 / 任意终端设备，并随时热插拔嵌套本地 Sub-MCP 与 Skills。**

```mermaid
flowchart LR
    subgraph CLIENTS["1. AI 客户端（一次配置）"]
        AI["Claude Code / Cursor\nCodex / Gemini CLI"]
    end

    subgraph GATEWAY["2. MCP Tunnel Gateway（公网统一网关）"]
        GW["统一 MCP 入口\n/mcp  |  /mcp/{ak}\nOAuth 2.1 · 策略引擎 · 工具分组\n/portal  &  /admin"]
    end

    subgraph DEVICES["3. 你的任意终端（零入站内网穿透）"]
        direction TB
        subgraph MAC["macOS / 个人电脑"]
            A1["Host Agent"]
            S1["内置工具 & Skills\nBash · 文件 · LSP"]
            M1["可插拔嵌套 Sub-MCP\nGitHub · Notion · 本地 HTTP"]
            A1 --- S1
            A1 --- M1
        end
        subgraph SRV["Linux 服务器 / 内网 VPC"]
            A2["Host Agent"]
            S2["内置工具 & Skills\nBash · run_cli · Code Mode"]
            M2["可插拔嵌套 Sub-MCP\nK8s · Postgres · 内网 API"]
            A2 --- S2
            A2 --- M2
        end
    end

    AI <-->|"HTTPS Streamable MCP\n(OAuth 2.1 / Bearer Token)"| GW
    A1 ==>|"出站 WSS\n(Ed25519 挑战-响应)"| GW
    A2 ==>|"出站 WSS\n(Ed25519 挑战-响应)"| GW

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

**核心价值：**
- **一次配置**：AI 客户端只需配置一个公网网关地址（`/mcp`），新增设备或本地 MCP 时无需反复修改客户端配置。
- **任意终端零入站穿透**：Mac、个人电脑、内网 Linux 服务器只需运行轻量 `mcp-tunnel-agent` 主动发起出站 WSS，无需公网 IP、无需路由器端口映射或放行入站防火墙。
- **嵌套 MCP 随插随拔**：在任意终端的 `~/.mcp-tunnel-agent/mcp_servers.json` 中增删本地 `stdio` / `HTTP` sub-MCP，网关自动发现并按组折叠暴露，客户端即刻可用。
- **零外部 Go 依赖**：`mcp-tunnel-gateway` 与 `mcp-tunnel-agent` 均基于纯 Go 标准库编译为 ~6 MB 静态单二进制。

---

## 支持的认证方式

MCP Tunnel 将 **调用侧认证（AI 客户端 / 浏览器 → Gateway）** 与 **宿主机接入认证（Agent → `/agent/ws`）** 彻底分离。

### 1. 调用侧认证方式对比

| 认证方式 | 配置方式 | 适用场景 | 核心能力与安全边界 |
|---|---|---|---|
| **OAuth 2.1 严格模式** *（生产推荐）* | `--auth-mode=oauth`<br>`--idp=oidc\|github\|local` | **生产环境 / 团队多人共用** | 纯 Go 标准库实现 RFC 9728 / 8414 / 7591 / 8707 / 9700 / 7009；强制 PKCE `S256`；**Ed25519 (EdDSA) JWT**（`typ: at+jwt`，拒绝 HMAC）；Refresh Token 轮换与重用吊销整族；`<data-dir>/oauth_state.json` 重启持久化；自动签发端到端 **Delegation JWT** 透传给本地 HTTP sub-MCP；支持单一回调 `/oauth/callback` 的 Portal SSO 一键登录（带 Login CSRF 防护）。 |
| **Portal 个人 MCP 令牌** | `/portal` 自助签发<br>`Authorization: Bearer mcpt_...` | **无浏览器 CLI / 自动化脚本** | 磁盘仅保存 **SHA-256 哈希**（明文仅创建时展示一次）；绑定用户 `sub`，支持机器所有权隔离与按 sub-MCP 分组共享；随时在 `/portal` 一键吊销。在 `oauth` 和 `token` 模式下均可用。 |
| **简易 API Token 模式** | `--auth-mode=token`<br>`--api-token=<secret>` | **个人快速自托管** | 常量时间 Bearer 校验（`subtle.ConstantTimeCompare`）；可选配置 `--admin-token`；零外部 IdP 依赖，开箱即用。 |
| **`HUB_KEY` 自助分组** | Agent 环境变量 `HUB_KEY` (>=16 字符)<br>客户端请求头 `X-Hub-Key` | **个人轻量多机分组** | Agent 启动读取后立即 `os.Unsetenv("HUB_KEY")` 防止子进程继承；Gateway 仅存 SHA-256 哈希；仅接受 `X-Hub-Key` 请求头（不接受 URL 参数）。**在 `--auth-mode=oauth` 下禁用作为独立调用鉴权凭据。** |

### 2. 宿主机 Agent 接入认证（防 AK 泄露劫持）

| 防护层 | 机制 | 安全效果 |
|---|---|---|
| **Ed25519 挑战-响应** *（始终强制开启）* | Agent 本地持久化 Ed25519 密钥对 `~/.mcp-tunnel-agent/identity.pem`（`0600`），`agent_ak = hex(sha256(pubKey)[:16])`。接入 `/agent/ws` 时 Gateway 下发 192-bit 随机 `auth_challenge` 一次性 nonce，Agent 用私钥签名证明身份。 | `agent_ak` 仅为**公开路由 ID**（可安全出现在 `/mcp/{ak}`、`list_agents` 与模型上下文中）。即便 `agent_ak` 泄露，攻击者没有宿主机私钥也**无法冒充、重放或顶号劫持**。 |
| **属主绑定与一键吊销** | `--owner-token` / `MCP_TUNNEL_OWNER_TOKEN`（由 `/portal` 或 30 分钟一次性安装码颁发），持久化在 `<data-dir>/agent_registry.json`。通过 `--require-agent-auth` 强制开启（`--auth-mode=oauth` 下默认开启）。 | 将宿主机绑定至指定账号 `OwnerSub`，禁止跨属主顶号；设备遗失或密钥泄露时可在 `/portal` 或 `/admin` 一键永久吊销 AK 并立刻断连。 |

---

## 核心特性

- **反向隧道与多模式路由**：支持 `/mcp`、`/mcp/v3` 聚合多机入口（内置 `list_agents` + 自动注入 `agent_ak`）、`/mcp/{ak}` 单机直连、`?agents=` / `?toolsets=` 范围收窄，以及连接绑定防伪造请求 ID。
- **现代 MCP 协议与扩展**：兼容 Streamable HTTP `2025-03-26` ~ `2026-07-28`（无状态 `server/discover`）、**SEP-2640 Skills over MCP**（`skill://<agent>/<path>`，限深 4 层、支持 `>`/`|` YAML 块标量、严防路径穿越与软链逃逸 + `list_skills`/`load_skill` 兼容工具）、持久化 **MCP Tasks**（默认 8s 同步预算超限自动转后台任务与取消）、**MRTR** 人工确认门（`input_required` 与下游透传）以及 **W3C Trace (SEP-414)** 链路审计。
- **上下文极简与高阶工具**：
  - **工具分组折叠 + `describe_tools`**：将大量 sub-MCP 工具折叠为按组命名的分发工具 `mcp_<group>`，按需查询完整 JSON Schema，压缩 80%+ 上下文体积。
  - **Code Mode (`mcp_exec`)**：通过每次调用隔离的 `0600` Unix Domain Socket 在宿主机运行只读 Python/Node 编排脚本（`mcp.list_tools`、`mcp.call`、并发 `mcp.call_many`），服务端硬拦截所有写操作、破坏性及需 MRTR 确认的工具。
  - **宿主机内置工具**：同步/异步 `run_bash` 作业系统（租约续期、增量 `offset`/`tail_lines`、进程组 `SIGKILL`、重启孤儿对账）、无 Shell 白名单 `run_cli`、原子权限保留文件工具（`list_files`/`read_file`/`write_file`/`str_replace`）、可选 LSP 代码语义引擎（`code_navigate`/`code_diagnose`/`code_refactor`，支持 Go/TS/Python 及冷启动预算保护）与可插拔输出降噪钩子（内置正则降噪器或 `rtk`）。
- **内嵌 Web 管理台与一键部署**：`//go:embed` 内嵌 `/portal` 自助门户与 `/admin` 控制台（零前端构建依赖、HttpOnly Cookie、同源 + CSRF Header 校验、CSP、严格防 XSS）；`install/agent.sh` 兼容 macOS Bash 3.2 LaunchAgent 与 Linux systemd，支持 `--dry-run`、`--uninstall [--purge]`、SHA-256 强制校验与原子 symlink 切换。

---

## 快速开始

### 方式一：开箱即用 Docker 镜像（GHCR）

每次发布 GitHub Release 会自动构建并推送多架构（`linux/amd64`、`linux/arm64`）镜像：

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

或直接使用 [docker-compose.yml](docker-compose.yml)：

```bash
docker compose up -d
```

### 方式二：生产环境 OAuth 2.1（接入 OIDC 或 GitHub）

在上游 IdP 中仅需配置一个回调地址：`https://mcp.example.com/oauth/callback`。

```bash
# 通用 OIDC（Google / Keycloak / Authentik / Dex / Okta）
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

### 方式三：一键接入宿主机 Agent

登录 `https://mcp.example.com/portal`，生成 30 分钟有效的一次性安装命令并在你的 Mac 或 Linux 服务器执行：

```bash
curl -fsSL "https://mcp.example.com/install/agent.sh?code=inst_..." | bash
```

或从源码构建并运行完整 9 组端到端冒烟测试：

```bash
make all   # go vet + go test -race + 静态编译
make e2e   # 启动真实双二进制运行 M1-M5 全链路测试
make cross # 交叉编译 linux/darwin (amd64/arm64) + SHA-256 校验文件
```

---

## 详细文档

- [docs/DESIGN.md](docs/DESIGN.md) — 架构设计说明
- [docs/QUICKSTART.md](docs/QUICKSTART.md) — 详细部署与客户端接入指南
- [docs/PROTOCOL.md](docs/PROTOCOL.md) — 反向隧道帧协议与 MCP 扩展规范
- [docs/SECURITY.md](docs/SECURITY.md) — 安全模型、Ed25519 身份、OAuth 2.1 与沙箱策略

## 仓库目录结构

```text
mcp-tunnel/
├── .github/workflows/    # CI（vet、race 测试、E2E、Docker 验证）与 Release（多平台二进制 + GHCR 镜像）
├── cmd/
│   ├── gateway/          # 公网 MCP Gateway 入口
│   └── agent/            # 宿主机 Agent 入口
├── pkg/
│   ├── mcpauth/          # 零依赖 OAuth 2.1 / Ed25519 JWT / RFC 9728/8414/7591/7009 / IdP / 持久化状态
│   ├── protocol/         # 零依赖 RFC 6455 WS + Ed25519 挑战-响应 + 帧协议 + W3C Trace + 脱敏
│   ├── policy/           # 服务端策略引擎（工具、路径、Skill、CLI 白名单、MRTR）
│   └── skills/           # SEP-2640 Skills 扫描器、YAML Frontmatter 解析与清单校验
├── internal/
│   ├── gateway/          # Streamable HTTP MCP 服务端、工具分组 + describe_tools、MRTR 确认门
│   │   ├── hub/          # 反向 WS Hub、Ed25519 挑战-响应、防劫持注册表与多租户隔离
│   │   ├── tasks/        # 持久化 MCP Tasks 状态机
│   │   ├── extensions/   # 2026-07-28 server/discover、SEP-2640 skills/resources、tasks/*
│   │   ├── audit/        # W3C Trace 结构化审计与 JSONL 存储
│   │   └── controlplane/ # /portal 与 /admin API、SSO 登录、哈希令牌、分组共享、/install/agent.sh
│   ├── agent/            # 反向 WS 客户端、HUB_KEY 擦除、工具注册与分发
│   │   ├── ak/           # 持久化 Ed25519 identity.pem 与派生 agent_ak
│   │   ├── bash/         # 同步/异步 Bash 作业管理器与输出降噪过滤器
│   │   ├── files/        # 受范围约束的原子文件工具
│   │   ├── cli/          # 无 Shell 白名单 run_cli 执行器
│   │   ├── codemode/     # Code Mode (mcp_exec) 隔离 UDS 沙箱与只读硬守卫
│   │   ├── submcp/       # 本地 Sub-MCP 托管（stdio 自重启 + HTTP 委托令牌/Trace 透传）
│   │   ├── skills/       # 本地 SEP-2640 Skill 适配器与兼容工具
│   │   └── lsp/          # LSP 语义引擎与冷启动超时预算
│   └── web/              # //go:embed 内嵌的 /portal 与 /admin 单页应用
├── install/agent.sh      # macOS Bash 3.2 LaunchAgent & Linux systemd 一键安装脚本
├── scripts/e2e_smoke.py  # M1-M5 全链路端到端测试脚本
├── Dockerfile            # 多架构 Buildx Dockerfile
├── docker-compose.yml    # 开箱即用 GHCR Compose 配置
├── Makefile
└── LICENSE
```
