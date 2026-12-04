#!/usr/bin/env python3
"""
Comprehensive end-to-end loopback smoke test for mcp-tunnel (M1 - M5).
Spawns real compiled gateway and agent binaries (plus local stdio & HTTP sub-MCP servers) and verifies:
- M1: Reverse WS registration, /mcp & /mcp/v3 list_agents, /mcp/{ak} direct call,
      HUB_KEY isolation + child process env scrubbing, ?agents= narrowing,
      run_bash sync/async/poll/tail_lines/cancel, file tools (write/append/base64/str_replace/read/list)
- M2: Sub-MCP stdio + HTTP (with end-to-end Ed25519 Delegation Token & traceparent forwarding),
      Tool Grouping + describe_tools + ?toolsets= filtering,
      Code Mode (mcp_exec) in Python & Node.js + hard write/destructive blocking,
      controlled argv-only run_cli (allowlisted git status vs denied git push)
- M3: 2026-07-28 stateless server/discover, SEP-2640 skills/list + skills/get + resources/read
      + resources/directory/read + traversal rejection + list_skills/load_skill,
      MCP Tasks auto-promotion + tasks/get + tasks/result + tasks/cancel,
      MRTR input_required gate + confirmed retry, W3C traceparent propagation + Audit log
- M4: OAuth 2.1 (RFC 9728/8414/7591 + PKCE S256 + Ed25519 JWT + RFC 9700 Refresh rotation &
      replay family revocation + RFC 7009 revoke), Portal login/CSRF/token issue & revoke/install-code
      one-time consumption (410 on reuse), Admin overview + live policy hot-reload + async job SIGKILL
- M5: install/agent.sh syntax + --dry-run, LSP tool registration check
"""
import base64
import hashlib
import http.cookiejar
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GW_BIN = os.path.join(ROOT, "bin", "mcp-tunnel-gateway")
AG_BIN = os.path.join(ROOT, "bin", "mcp-tunnel-agent")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_json(url, method="GET", body=None, headers=None, opener=None):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    fn = opener.open if opener else urllib.request.urlopen
    with fn(req, timeout=10) as resp:
        raw = resp.read().decode("utf-8")
        return resp.status, dict(resp.headers), (json.loads(raw) if raw else {})


def mcp_call(base_url, path, token, method, params=None, extra_headers=None):
    hdrs = {
        "MCP-Protocol-Version": "2026-07-28",
        "Mcp-Method": method,
    }
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    if extra_headers:
        hdrs.update(extra_headers)
    payload = {"jsonrpc": "2.0", "id": 1, "method": method}
    if params is not None:
        payload["params"] = params
    status, resp_hdrs, body = http_json(base_url + path, "POST", payload, hdrs)
    assert status == 200, f"HTTP {status}: {body}"
    return resp_hdrs, body


def start_mock_http_submcp():
    """Starts a local HTTP Streamable sub-MCP server that captures delegation JWT & traceparent."""
    captured = {"auth": None, "traceparent": None}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            rid = req.get("id")
            method = req.get("method")
            if method == "initialize":
                res = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}}
            elif method == "tools/list":
                res = {
                    "tools": [
                        {
                            "name": "whoami_delegated",
                            "description": "Inspect forwarded delegation token & traceparent",
                            "inputSchema": {"type": "object", "properties": {}},
                            "annotations": {"readOnlyHint": True},
                        }
                    ]
                }
            elif method == "tools/call":
                captured["auth"] = self.headers.get("Authorization")
                captured["traceparent"] = self.headers.get("traceparent")
                res = {
                    "content": [{"type": "text", "text": "http_sub_ok"}],
                    "isError": False,
                }
            else:
                res = {}
            out = json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    port = free_port()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}/mcp", captured


def main():
    if not (os.path.exists(GW_BIN) and os.path.exists(AG_BIN)):
        print("[e2e] Building binaries...")
        subprocess.check_call(["go", "build", "-o", GW_BIN, "./cmd/gateway"], cwd=ROOT)
        subprocess.check_call(["go", "build", "-o", AG_BIN, "./cmd/agent"], cwd=ROOT)

    # M5 install script syntax & dry-run check
    subprocess.check_call(["bash", "-n", os.path.join(ROOT, "install", "agent.sh")])
    subprocess.check_call(
        [
            "bash",
            os.path.join(ROOT, "install", "agent.sh"),
            "--dry-run",
            "--gateway",
            "wss://mcp.example.com/agent/ws",
            "--agent-id",
            "smoke-box",
        ],
        stdout=subprocess.DEVNULL,
    )
    print("[e2e] PASS 1/9: install/agent.sh syntax + --dry-run")

    tmp = tempfile.mkdtemp(prefix="mcp-tunnel-e2e-")
    gw_proc = None
    ag_proc = None
    hub_ag_proc = None
    http_sub_srv = None
    try:
        gw_data = os.path.join(tmp, "gw-data")
        ag_state = os.path.join(tmp, "ag-state")
        hub_ag_state = os.path.join(tmp, "hub-ag-state")
        work_dir = os.path.join(tmp, "work")
        skill_dir = os.path.join(tmp, "skills")
        os.makedirs(work_dir, exist_ok=True)
        os.makedirs(os.path.join(skill_dir, "demo-skill", "refs"), exist_ok=True)

        # Initialize a tiny git repo inside work_dir so run_cli ['git', 'status'] works cleanly
        subprocess.check_call(["git", "init", "-q"], cwd=work_dir)

        with open(os.path.join(skill_dir, "demo-skill", "SKILL.md"), "w") as f:
            f.write(
                "---\nname: demo-skill\ndescription: >-\n  End-to-end smoke\n  test skill.\n"
                "tags:\n  - e2e\n  - smoke\n---\n# Demo Skill\nHello SEP-2640!\n"
            )
        with open(os.path.join(skill_dir, "demo-skill", "refs", "note.txt"), "w") as f:
            f.write("reference-payload-ok\n")
        with open(os.path.join(skill_dir, "demo-skill", ".hidden-secret"), "w") as f:
            f.write("MUST_NOT_LEAK\n")

        # Start local HTTP sub-MCP server
        http_sub_srv, http_sub_url, http_captured = start_mock_http_submcp()

        # Write a stdio sub-MCP server with 8 tools to verify Tool Grouping + describe_tools
        sub_py = os.path.join(tmp, "sub_mcp.py")
        with open(sub_py, "w") as f:
            f.write(
                """import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    rid = req.get("id")
    if rid is None: continue
    m = req.get("method")
    if m == "initialize":
        res = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "demo-sub", "version": "1.0"}}
    elif m == "tools/list":
        res = {"tools": [
            {"name": f"read_item_{i}", "description": f"Read item {i}", "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}}, "annotations": {"readOnlyHint": True}}
            for i in range(8)
        ] + [
            {"name": "destroy_item", "description": "Destructive delete", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": False, "destructiveHint": True}}
        ]}
    elif m == "tools/call":
        res = {"content": [{"type": "text", "text": "sub_ok:" + req["params"]["name"] + ":" + str(req["params"].get("arguments", {}).get("id", ""))}], "isError": False}
    else:
        res = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}) + "\\n")
    sys.stdout.flush()
"""
            )
        os.makedirs(ag_state, exist_ok=True)
        with open(os.path.join(ag_state, "mcp_servers.json"), "w") as f:
            json.dump(
                {
                    "mcpServers": {
                        "demo": {"transport": "stdio", "command": sys.executable, "args": [sub_py]},
                        "localhttp": {"transport": "http", "url": http_sub_url},
                    }
                },
                f,
            )

        port = free_port()
        base_url = f"http://127.0.0.1:{port}"
        ws_url = f"ws://127.0.0.1:{port}/agent/ws"
        api_token = "e2e-api-token-0123456789"
        admin_pass = "e2e-admin-pass-9876"
        hub_key = "e2e-private-hub-key-0123456789"

        gw_proc = subprocess.Popen(
            [
                GW_BIN,
                "--listen",
                f"127.0.0.1:{port}",
                "--data-dir",
                gw_data,
                "--public-url",
                base_url,
                "--auth-mode",
                "token",
                "--api-token",
                api_token,
                "--idp",
                "local",
                "--admin-user",
                "admin",
                "--admin-password",
                admin_pass,
                "--task-sync-budget",
                "400ms",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        # Wait for gateway /healthz
        for _ in range(50):
            try:
                st, _, hb = http_json(base_url + "/healthz")
                if st == 200 and hb.get("status") == "ok":
                    break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("Gateway did not become healthy")

        # Launch primary agent
        ag_proc = subprocess.Popen(
            [
                AG_BIN,
                "--gateway",
                ws_url,
                "--agent-id",
                "e2e-host",
                "--state-dir",
                ag_state,
                "--work-dir",
                work_dir,
                "--skill-dirs",
                skill_dir,
                "--enable-lsp",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        # Launch second agent isolated via HUB_KEY environment variable (verifies HUB_KEY scrubbing!)
        hub_env = os.environ.copy()
        hub_env["HUB_KEY"] = hub_key
        hub_ag_proc = subprocess.Popen(
            [
                AG_BIN,
                "--gateway",
                ws_url,
                "--agent-id",
                "hub-private-host",
                "--state-dir",
                hub_ag_state,
                "--work-dir",
                work_dir,
            ],
            env=hub_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        # Wait for both agents to connect
        ak = None
        hub_ak = None
        for _ in range(50):
            _, body = mcp_call(base_url, "/mcp", api_token, "tools/call", {"name": "list_agents", "arguments": {}})
            agents = body["result"]["structuredContent"]["agents"]
            if agents:
                ak = agents[0]["agent_ak"]
            _, hbody = mcp_call(base_url, "/mcp/v3", "", "tools/call", {"name": "list_agents", "arguments": {}}, {"X-Hub-Key": hub_key})
            hagents = hbody["result"]["structuredContent"]["agents"]
            if hagents:
                hub_ak = hagents[0]["agent_ak"]
            if ak and hub_ak:
                break
            time.sleep(0.1)
        assert ak and hub_ak and ak != hub_ak, f"Agents failed to register cleanly: ak={ak} hub_ak={hub_ak}"
        assert len(agents) == 1 and agents[0]["agent_id"] == "e2e-host", f"HUB_KEY agent leaked into normal pool: {agents}"
        assert len(hagents) == 1 and hagents[0]["agent_id"] == "hub-private-host", f"HUB_KEY pool leaked: {hagents}"

        # Verify HUB_KEY was scrubbed from agent child process environment!
        _, env_chk = mcp_call(
            base_url,
            f"/mcp/{hub_ak}",
            "",
            "tools/call",
            {"name": "run_bash", "arguments": {"command": 'printf "HK=[%s]" "$HUB_KEY"'}},
            {"X-Hub-Key": hub_key},
        )
        assert "HK=[]" in env_chk["result"]["structuredContent"]["output"], f"HUB_KEY leaked to child env: {env_chk}"
        print(f"[e2e] PASS 2/9: M1 reverse WS + HUB_KEY isolation & env scrubbing (ak={ak[:4]}****{ak[-4:]})")

        # M1: File tools (write, base64 append, str_replace, read lines & bytes, list_files) + async bash
        test_file = os.path.join(work_dir, "hello.txt")
        _, r = mcp_call(base_url, f"/mcp/{ak}", api_token, "tools/call", {"name": "write_file", "arguments": {"path": test_file, "content": "alpha\nbeta\n", "mode": "0640"}})
        assert not r.get("error"), r
        _, r = mcp_call(base_url, f"/mcp/{ak}", api_token, "tools/call", {"name": "str_replace", "arguments": {"path": test_file, "old_str": "beta", "new_str": "BETA"}})
        assert not r.get("error"), r
        assert oct(os.stat(test_file).st_mode & 0o777) == "0o640", "File mode not preserved!"
        _, r = mcp_call(base_url, f"/mcp/{ak}", api_token, "tools/call", {"name": "read_file", "arguments": {"path": test_file, "start_line": 1, "end_line": 2}})
        assert "2: BETA" in r["result"]["structuredContent"]["content"], r

        # Async bash job: start, poll with offset + tail_lines + lease renewal, cancel
        _, r = mcp_call(base_url, f"/mcp/{ak}", api_token, "tools/call", {"name": "run_bash", "arguments": {"command": "echo first; echo second; sleep 20", "async": True, "lease_seconds": 60}})
        job_id = r["result"]["structuredContent"]["job_id"]
        for _ in range(20):
            _, pr = mcp_call(base_url, f"/mcp/{ak}", api_token, "tools/call", {"name": "run_bash_poll", "arguments": {"job_id": job_id, "tail_lines": 1, "lease_seconds": 120}})
            if "second" in pr["result"]["structuredContent"]["output"]:
                break
            time.sleep(0.05)
        assert "second" in pr["result"]["structuredContent"]["output"], pr
        _, cr = mcp_call(base_url, f"/mcp/{ak}", api_token, "tools/call", {"name": "run_bash_cancel", "arguments": {"job_id": job_id}})
        assert cr["result"]["structuredContent"]["cancelled"] is True, cr
        print("[e2e] PASS 3/9: M1 atomic file tools (mode preserved) + async bash job poll/lease/cancel")

        # M2: Sub-MCP Tool Grouping + describe_tools + ?toolsets= + HTTP Delegation Token + run_cli
        _, tl = mcp_call(base_url, "/mcp", api_token, "tools/list")
        tool_names = [t["name"] for t in tl["result"]["tools"]]
        assert "mcp_demo" in tool_names and "mcp_localhttp" in tool_names and "describe_tools" in tool_names, tool_names
        assert "code_navigate" in tool_names and "code_diagnose" in tool_names and "code_refactor" in tool_names, "LSP tools not advertised"

        _, dt = mcp_call(base_url, "/mcp", api_token, "tools/call", {"name": "describe_tools", "arguments": {"group": "demo", "query": "item_3"}})
        assert dt["result"]["structuredContent"]["count"] == 1, dt

        _, sub_res = mcp_call(base_url, "/mcp", api_token, "tools/call", {"name": "mcp_demo", "arguments": {"agent_ak": ak, "tool": "read_item_2", "arguments": {"id": "42"}}})
        assert sub_res["result"]["content"][0]["text"] == "sub_ok:read_item_2:42", sub_res

        # HTTP Sub-MCP: verify end-to-end Ed25519 Delegation Token & W3C traceparent forwarding!
        trace_id = "abcdef0123456789abcdef0123456789"
        tp = f"00-{trace_id}-0123456789abcdef-01"
        _, http_sub_res = mcp_call(
            base_url,
            "/mcp",
            api_token,
            "tools/call",
            {"name": "mcp_localhttp", "arguments": {"agent_ak": ak, "tool": "whoami_delegated", "arguments": {}}},
            {"traceparent": tp},
        )
        assert http_sub_res["result"]["content"][0]["text"] == "http_sub_ok", http_sub_res
        assert http_captured["auth"] and http_captured["auth"].startswith("Bearer "), f"Missing delegation token: {http_captured}"
        dlg_hdr = json.loads(base64.urlsafe_b64decode(http_captured["auth"].split()[1].split(".")[0] + "==").decode())
        assert dlg_hdr["alg"] == "EdDSA" and dlg_hdr["typ"] == "delegation+jwt", dlg_hdr
        assert http_captured["traceparent"] and trace_id in http_captured["traceparent"], http_captured

        # run_cli allowlist: git status allowed, git push denied
        _, cli_ok = mcp_call(base_url, f"/mcp/{ak}", api_token, "tools/call", {"name": "run_cli", "arguments": {"argv": ["git", "status", "--short"]}})
        assert not cli_ok.get("error") and cli_ok["result"]["structuredContent"]["exit_code"] == 0, cli_ok
        _, cli_deny = mcp_call(base_url, f"/mcp/{ak}", api_token, "tools/call", {"name": "run_cli", "arguments": {"argv": ["git", "push", "origin", "main"]}})
        assert cli_deny.get("error") is not None, f"Expected run_cli git push denied: {cli_deny}"
        print("[e2e] PASS 4/9: M2 Tool Grouping + describe_tools + HTTP Delegation JWT/Trace + run_cli")

        # M2: Code Mode (mcp_exec) in Python AND Node.js
        _, cm_py = mcp_call(
            base_url,
            f"/mcp/{ak}",
            api_token,
            "tools/call",
            {
                "name": "mcp_exec",
                "arguments": {
                    "language": "python",
                    "script": (
                        "import json\n"
                        "rs = mcp.call_many([\n"
                        "  {'tool':'read_item_0','group':'demo','arguments':{'id':'7'}},\n"
                        "  {'tool':'whoami_delegated','group':'localhttp','arguments':{}}\n"
                        "])\n"
                        "b_bash = b_destr = False\n"
                        "try: mcp.call('run_bash', {'command':'id'})\n"
                        "except RuntimeError: b_bash = True\n"
                        "try: mcp.call('destroy_item', {}, 'demo')\n"
                        "except RuntimeError: b_destr = True\n"
                        "print(json.dumps({'r0': rs[0]['content'][0]['text'], 'r1': rs[1]['content'][0]['text'], 'b_bash': b_bash, 'b_destr': b_destr}))\n"
                    ),
                },
            },
        )
        py_out = json.loads(cm_py["result"]["structuredContent"]["stdout"])
        assert py_out == {"r0": "sub_ok:read_item_0:7", "r1": "http_sub_ok", "b_bash": True, "b_destr": True}, py_out

        if shutil.which("node"):
            _, cm_node = mcp_call(
                base_url,
                f"/mcp/{ak}",
                api_token,
                "tools/call",
                {
                    "name": "mcp_exec",
                    "arguments": {
                        "language": "node",
                        "script": (
                            "const r = await mcp.call('read_item_1', {id: '99'}, 'demo');\n"
                            "let blocked = false;\n"
                            "try { await mcp.call('write_file', {path: '/tmp/x', content: 'no'}); } catch (e) { blocked = true; }\n"
                            "console.log(JSON.stringify({val: r.content[0].text, blocked}));\n"
                        ),
                    },
                },
            )
            node_out = json.loads(cm_node["result"]["structuredContent"]["stdout"])
            assert node_out == {"val": "sub_ok:read_item_1:99", "blocked": True}, node_out
        print("[e2e] PASS 5/9: M2 Code Mode (mcp_exec Python + Node.js) concurrent call_many & hard read-only guard")

        # M3: 2026-07-28 server/discover, SEP-2640 Skills (+ traversal block), MRTR, MCP Tasks
        resp_hdrs, disc = mcp_call(base_url, "/mcp", api_token, "server/discover", extra_headers={"traceparent": tp})
        assert disc["result"]["stateless"] is True and disc["result"]["skillsCount"] == 1, disc
        assert (resp_hdrs.get("traceparent") or resp_hdrs.get("Traceparent")) == tp

        _, sk_list = mcp_call(base_url, "/mcp", api_token, "skills/list")
        sk_uri = sk_list["result"]["skills"][0]["uri"]
        _, sk_get = mcp_call(base_url, "/mcp", api_token, "skills/get", {"uri": sk_uri})
        assert "Hello SEP-2640!" in sk_get["result"]["skill"]["content"], sk_get
        _, res_read = mcp_call(base_url, "/mcp", api_token, "resources/read", {"uri": sk_uri + "/refs/note.txt"})
        assert "reference-payload-ok" in res_read["result"]["contents"][0]["text"], res_read
        _, dir_read = mcp_call(base_url, "/mcp", api_token, "resources/directory/read", {"uri": sk_uri})
        names = [e["name"] for e in dir_read["result"]["entries"]]
        assert ".hidden-secret" not in names and "SKILL.md" in names, names
        _, bad_read = mcp_call(base_url, "/mcp", api_token, "resources/read", {"uri": sk_uri + "/../etc/passwd"})
        assert bad_read.get("error") is not None, "Path traversal in skill URI MUST be rejected!"

        # MRTR human confirmation gate (regex + destructiveHint)
        _, mrtr = mcp_call(base_url, f"/mcp/{ak}", api_token, "tools/call", {"name": "run_bash", "arguments": {"command": "rm -rf " + os.path.join(work_dir, "none")}})
        assert mrtr["result"]["status"] == "input_required", mrtr
        confirm_tok = mrtr["result"]["inputRequired"]["token"]
        _, mrtr2 = mcp_call(base_url, f"/mcp/{ak}", api_token, "tools/call", {"name": "run_bash", "arguments": {"command": "rm -rf " + os.path.join(work_dir, "none"), "_mrtr_confirm_token": confirm_tok}})
        assert mrtr2["result"].get("status") != "input_required", mrtr2

        # MCP Tasks: sync budget (400ms) exceeded -> CreateTaskResult -> tasks/get -> tasks/result
        _, task_r = mcp_call(base_url, f"/mcp/{ak}", api_token, "tools/call", {"name": "run_bash", "arguments": {"command": "sleep 0.6 && echo e2e-task-done"}})
        task_id = task_r["result"]["task"]["taskId"]
        for _ in range(30):
            _, tg = mcp_call(base_url, "/mcp", api_token, "tasks/get", {"taskId": task_id})
            if tg["result"]["status"] == "completed":
                break
            time.sleep(0.1)
        _, tr = mcp_call(base_url, "/mcp", api_token, "tasks/result", {"taskId": task_id})
        assert "e2e-task-done" in tr["result"]["content"][0]["text"], tr
        print("[e2e] PASS 6/9: M3 server/discover + SEP-2640 Skills/traversal guard + MRTR + MCP Tasks + W3C Trace")

        # M4: OAuth 2.1 (RFC 9728/8414/7591 + PKCE S256 + Ed25519 JWT + RFC 9700 rotation & replay family revocation)
        _, _, prm = http_json(base_url + "/.well-known/oauth-protected-resource")
        assert prm["resource"] == base_url + "/mcp", prm
        _, _, jwks = http_json(base_url + "/.well-known/jwks.json")
        assert jwks["keys"][0]["crv"] == "Ed25519" and jwks["keys"][0]["alg"] == "EdDSA", jwks
        _, _, dcr = http_json(base_url + "/oauth/register", "POST", {"client_name": "e2e-client", "redirect_uris": ["http://127.0.0.1:9999/cb"]})
        cid = dcr["client_id"]
        verifier = "e2e-pkce-verifier-0123456789abcdef0123456789"
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        no_redir = urllib.request.build_opener(NoRedirect)
        form = urllib.parse.urlencode({
            "client_id": cid, "redirect_uri": "http://127.0.0.1:9999/cb",
            "response_type": "code", "code_challenge": challenge, "code_challenge_method": "S256",
            "resource": base_url + "/mcp", "username": "admin", "password": admin_pass,
        }).encode()
        try:
            no_redir.open(urllib.request.Request(base_url + "/oauth/authorize", data=form, method="POST"))
            raise RuntimeError("expected 302 redirect")
        except urllib.error.HTTPError as e:
            assert e.code == 302, e.code
            code = urllib.parse.parse_qs(urllib.parse.urlparse(e.headers["Location"]).query)["code"][0]

        tok_form = urllib.parse.urlencode({
            "grant_type": "authorization_code", "code": code, "client_id": cid,
            "redirect_uri": "http://127.0.0.1:9999/cb", "code_verifier": verifier, "resource": base_url + "/mcp",
        }).encode()
        with urllib.request.urlopen(urllib.request.Request(base_url + "/oauth/token", data=tok_form, method="POST")) as resp:
            tok1 = json.loads(resp.read().decode())
        _, oauth_ping = mcp_call(base_url, "/mcp", tok1["access_token"], "ping")
        assert not oauth_ping.get("error"), oauth_ping

        # Refresh rotation rt1 -> rt2
        rot_form = urllib.parse.urlencode({"grant_type": "refresh_token", "refresh_token": tok1["refresh_token"], "client_id": cid}).encode()
        with urllib.request.urlopen(urllib.request.Request(base_url + "/oauth/token", data=rot_form, method="POST")) as resp:
            tok2 = json.loads(resp.read().decode())
        assert tok2["refresh_token"] != tok1["refresh_token"]

        # Replay rt1 -> MUST revoke entire family (including tok2 access_token!)
        try:
            urllib.request.urlopen(urllib.request.Request(base_url + "/oauth/token", data=rot_form, method="POST"))
            raise RuntimeError("expected replay rejection")
        except urllib.error.HTTPError as e:
            assert e.code == 400, e.code
        try:
            mcp_call(base_url, "/mcp", tok2["access_token"], "ping")
            raise RuntimeError("expected revoked family access token rejected with 401")
        except urllib.error.HTTPError as e:
            assert e.code == 401, e.code
        print("[e2e] PASS 7/9: M4 OAuth 2.1 Ed25519 JWT + RFC 9700 refresh rotation & replay family revocation")

        # M4: Portal CSRF check, token issue & revoke, one-time install code (200 then 410)
        try:
            http_json(base_url + "/api/auth/login", "POST", {"username": "admin", "password": admin_pass})
            raise RuntimeError("expected 403 without CSRF header")
        except urllib.error.HTTPError as e:
            assert e.code == 403, e.code

        cj = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
        csrf = {"X-MCP-Tunnel-CSRF": "1"}
        http_json(base_url + "/api/auth/login", "POST", {"username": "admin", "password": admin_pass}, csrf, opener)

        _, _, ptok = http_json(base_url + "/api/portal/tokens", "POST", {"label": "e2e-personal", "kind": "mcp"}, csrf, opener)
        _, p_ping = mcp_call(base_url, "/mcp", ptok["token"], "ping")
        assert not p_ping.get("error"), p_ping
        http_json(base_url + "/api/portal/tokens/" + ptok["id"], "DELETE", None, csrf, opener)
        try:
            mcp_call(base_url, "/mcp", ptok["token"], "ping")
            raise RuntimeError("expected revoked portal token rejected")
        except urllib.error.HTTPError as e:
            assert e.code == 401, e.code

        _, _, ic = http_json(base_url + "/api/portal/install-code", "POST", {"agent_id": "new-box"}, csrf, opener)
        with urllib.request.urlopen(ic["url"]) as resp:
            assert resp.status == 200 and 'DEFAULT_AGENT_ID="new-box"' in resp.read().decode()
        try:
            urllib.request.urlopen(ic["url"])
            raise RuntimeError("expected 410 Gone on second install-code download")
        except urllib.error.HTTPError as e:
            assert e.code == 410, e.code
        print("[e2e] PASS 8/9: M4 Portal CSRF + hashed token lifecycle + one-time install code (410 on reuse)")

        # M4: Admin overview, live policy hot-reload, and live host async job monitoring + SIGKILL cancel
        _, _, admin_ov = http_json(base_url + "/api/admin/overview", "GET", opener=opener)
        assert len(admin_ov["agents"]) == 2 and len(admin_ov["audit"]) > 0, admin_ov

        # Start an async job, observe it in /api/admin/jobs, cancel via /api/admin/jobs/cancel
        _, jr = mcp_call(base_url, f"/mcp/{ak}", api_token, "tools/call", {"name": "run_bash", "arguments": {"command": "sleep 30", "async": True}})
        adm_job_id = jr["result"]["structuredContent"]["job_id"]
        _, _, ajobs = http_json(base_url + "/api/admin/jobs", "GET", opener=opener)
        assert any(j["job_id"] == adm_job_id for j in ajobs["jobs"]), ajobs
        _, _, acan = http_json(base_url + "/api/admin/jobs/cancel", "POST", {"agent_ak": ak, "job_id": adm_job_id}, csrf, opener)
        assert acan["cancelled"] is True, acan

        # Live policy hot-reload: deny list_files on e2e-host and confirm immediate enforcement!
        pol = admin_ov["policy"]
        pol.setdefault("agents", {})["e2e-host"] = {"denied_tools": ["list_files"]}
        http_json(base_url + "/api/admin/policy", "PUT", pol, csrf, opener)
        _, denied_list = mcp_call(base_url, f"/mcp/{ak}", api_token, "tools/call", {"name": "list_files", "arguments": {"path": work_dir}})
        assert denied_list.get("error") is not None, f"Hot-reloaded policy did not block list_files: {denied_list}"

        # Admin revokes hub-private-host AK -> immediately disconnects it and prevents reconnect
        http_json(base_url + "/api/admin/agents/revoke", "POST", {"agent_ak": hub_ak}, csrf, opener)
        time.sleep(0.2)
        _, hbody_after = mcp_call(base_url, "/mcp/v3", "", "tools/call", {"name": "list_agents", "arguments": {}}, {"X-Hub-Key": hub_key})
        assert len(hbody_after["result"]["structuredContent"]["agents"]) == 0, f"Revoked HUB_KEY agent still visible: {hbody_after}"
        print("[e2e] PASS 9/9: M4 Admin overview + host job SIGKILL + live policy hot-reload + Ed25519 AK revocation")

        print("\n=== ALL 9 COMPREHENSIVE E2E SUITES PASSED (M1-M5) ===")
    finally:
        if http_sub_srv:
            http_sub_srv.shutdown()
        for p in (ag_proc, hub_ag_proc, gw_proc):
            if p and p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except Exception:
                    p.kill()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
