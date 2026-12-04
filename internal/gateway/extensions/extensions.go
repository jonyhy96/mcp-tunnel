package extensions

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/mcp-tunnel/mcp-tunnel/internal/gateway"
	"github.com/mcp-tunnel/mcp-tunnel/internal/gateway/audit"
	"github.com/mcp-tunnel/mcp-tunnel/internal/gateway/hub"
	"github.com/mcp-tunnel/mcp-tunnel/internal/gateway/tasks"
	"github.com/mcp-tunnel/mcp-tunnel/pkg/protocol"
	"github.com/mcp-tunnel/mcp-tunnel/pkg/skills"
)

// Install wires SEP-2640 Skills over MCP, 2026-07-28 stateless server/discover,
// persisted MCP Tasks, and Audit recording onto a gateway.Server.
func Install(s *gateway.Server, taskMgr *tasks.Manager, auditStore *audit.Store) {
	s.SetExperimentalCapability("io.modelcontextprotocol/skills", map[string]any{
		"version": "2026-01",
		"schemes": []string{"skill"},
	})
	s.SetExperimentalCapability("resources", map[string]any{
		"listChanged": true,
	})
	if taskMgr != nil {
		s.SetExperimentalCapability("tasks", map[string]any{
			"list":   map[string]any{},
			"cancel": map[string]any{},
			"requests": map[string]any{
				"tools": map[string]any{"call": map[string]any{}},
			},
		})
		s.SetTaskRunner(func(ctx context.Context, reqCtx gateway.MCPRequestContext, toolName string, exec func(execCtx context.Context) (protocol.ToolResultPayload, error)) (any, error) {
			return taskMgr.Run(ctx, tasks.RunOptions{
				OwnerSub:     reqCtx.Caller.Subject,
				ToolName:     toolName,
				TraceID:      reqCtx.Trace.TraceID,
				ForceTask:    reqCtx.RequestTask,
				FormatResult: gateway.FormatToolResult,
			}, exec)
		})
	}
	if auditStore != nil {
		s.SetAuditRecorder(auditStore.Record)
	}

	s.AddMethodExtension(func(ctx context.Context, reqCtx gateway.MCPRequestContext, method string, params json.RawMessage) (any, *gateway.JSONRPCError, bool) {
		switch method {
		case "server/discover":
			return handleServerDiscover(s, reqCtx), nil, true
		case "skills/list":
			res, err := handleSkillsList(s, reqCtx)
			return res, err, true
		case "skills/get":
			res, err := handleSkillsGet(ctx, s, reqCtx, params)
			return res, err, true
		case "resources/read":
			res, err := handleResourcesRead(ctx, s, reqCtx, params, false)
			return res, err, true
		case "resources/directory/read":
			res, err := handleResourcesRead(ctx, s, reqCtx, params, true)
			return res, err, true
		case "tasks/get":
			res, err := handleTasksGet(taskMgr, reqCtx, params)
			return res, err, true
		case "tasks/result":
			res, err := handleTasksResult(taskMgr, reqCtx, params)
			return res, err, true
		case "tasks/list":
			res, err := handleTasksList(taskMgr, reqCtx)
			return res, err, true
		case "tasks/cancel":
			res, err := handleTasksCancel(taskMgr, reqCtx, params)
			return res, err, true
		default:
			return nil, nil, false
		}
	})
}

func handleServerDiscover(s *gateway.Server, reqCtx gateway.MCPRequestContext) map[string]any {
	accesses := s.ResolveAccessList(reqCtx)
	toolsResp := s.HandleToolsList(reqCtx)
	toolsList, _ := toolsResp["tools"].([]map[string]any)
	skillsResp, _ := handleSkillsList(s, reqCtx)
	skillsList, _ := skillsResp["skills"].([]map[string]any)

	toolNames := make([]string, 0, len(toolsList))
	for _, t := range toolsList {
		if n, ok := t["name"].(string); ok {
			toolNames = append(toolNames, n)
		}
	}

	return map[string]any{
		"protocolVersion": reqCtx.ProtocolVersion,
		"stateless":       true,
		"serverInfo":      map[string]any{"name": "mcp-tunnel-gateway", "version": gateway.Version},
		"capabilities":    s.ServerCapabilities(),
		"endpoints": map[string]any{
			"aggregated": []string{"/mcp", "/mcp/v3"},
			"direct":     "/mcp/{agent_ak}",
		},
		"agentsCount": len(accesses),
		"toolsCount":  len(toolNames),
		"tools":       toolNames,
		"skillsCount": len(skillsList),
	}
}

func handleSkillsList(s *gateway.Server, reqCtx gateway.MCPRequestContext) (map[string]any, *gateway.JSONRPCError) {
	accesses := s.ResolveAccessList(reqCtx)
	items := make([]map[string]any, 0, 16)
	for _, acc := range accesses {
		if !acc.FullAccess {
			continue
		}
		sess := acc.Session
		for _, sk := range sess.SnapshotSkills() {
			if err := s.Policy().CheckSkill(sess.AgentID, sk.Name); err != nil {
				continue
			}
			items = append(items, map[string]any{
				"uri":         fmt.Sprintf("skill://%s/%s", sess.AgentAK, sk.Path),
				"name":        sk.Name,
				"description": sk.Description,
				"agent_id":    sess.AgentID,
				"agent_ak":    sess.AgentAK,
				"path":        sk.Path,
				"files":       sk.Files,
				"tags":        sk.Tags,
			})
		}
	}
	return map[string]any{"skills": items}, nil
}

func handleSkillsGet(ctx context.Context, s *gateway.Server, reqCtx gateway.MCPRequestContext, params json.RawMessage) (map[string]any, *gateway.JSONRPCError) {
	started := time.Now()
	var p struct {
		URI     string `json:"uri"`
		Name    string `json:"name"`
		AgentAK string `json:"agent_ak"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, &gateway.JSONRPCError{Code: -32602, Message: "invalid skills/get params"}
	}

	var targetSess *hub.AgentSession
	var targetSkill protocol.SkillSummary
	var found bool

	if p.URI != "" {
		agentRef, relPath, err := skills.ParseSkillURI(p.URI)
		if err != nil {
			return nil, &gateway.JSONRPCError{Code: -32602, Message: err.Error()}
		}
		sess, rpcErr := resolveVisibleSkillAgent(s, reqCtx, agentRef)
		if rpcErr != nil {
			return nil, rpcErr
		}
		for _, sk := range sess.SnapshotSkills() {
			if sk.Path == relPath || sk.Name == relPath || strings.HasPrefix(relPath, sk.Path+"/") {
				targetSess = sess
				targetSkill = sk
				found = true
				break
			}
		}
	} else {
		for _, acc := range s.ResolveAccessList(reqCtx) {
			if !acc.FullAccess {
				continue
			}
			if p.AgentAK != "" && acc.Session.AgentAK != p.AgentAK {
				continue
			}
			for _, sk := range acc.Session.SnapshotSkills() {
				if sk.Name == p.Name || sk.Path == p.Name {
					targetSess = acc.Session
					targetSkill = sk
					found = true
					break
				}
			}
			if found {
				break
			}
		}
	}

	if !found || targetSess == nil {
		return nil, &gateway.JSONRPCError{Code: -32004, Message: "skill not found"}
	}
	if err := s.Policy().CheckSkill(targetSess.AgentID, targetSkill.Name); err != nil {
		s.RecordAudit(audit.Entry{
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
			TraceID:     reqCtx.Trace.TraceID,
			TraceParent: reqCtx.Trace.String(),
			CallerSub:   reqCtx.Caller.Subject,
			Method:      "skills/get",
			Tool:        targetSkill.Name,
			AgentID:     targetSess.AgentID,
			AgentAK:     protocol.RedactSecret(targetSess.AgentAK),
			Status:      "denied",
			DurationMs:  time.Since(started).Milliseconds(),
			Error:       err.Error(),
		})
		return nil, &gateway.JSONRPCError{Code: -32003, Message: err.Error()}
	}

	res, err := s.Hub().ReadSkill(ctx, targetSess, path.Join(targetSkill.Path, "SKILL.md"), false, reqCtx.Trace.Child())
	if err != nil {
		return nil, &gateway.JSONRPCError{Code: -32000, Message: err.Error()}
	}
	if res.Error != "" {
		return nil, &gateway.JSONRPCError{Code: -32004, Message: res.Error}
	}

	s.RecordAudit(audit.Entry{
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
		TraceID:     reqCtx.Trace.TraceID,
		TraceParent: reqCtx.Trace.String(),
		CallerSub:   reqCtx.Caller.Subject,
		Method:      "skills/get",
		Tool:        targetSkill.Name,
		AgentID:     targetSess.AgentID,
		AgentAK:     protocol.RedactSecret(targetSess.AgentAK),
		Status:      "ok",
		DurationMs:  time.Since(started).Milliseconds(),
	})

	return map[string]any{
		"skill": map[string]any{
			"uri":         fmt.Sprintf("skill://%s/%s", targetSess.AgentAK, targetSkill.Path),
			"name":        targetSkill.Name,
			"description": targetSkill.Description,
			"agent_id":    targetSess.AgentID,
			"agent_ak":    targetSess.AgentAK,
			"files":       targetSkill.Files,
			"tags":        targetSkill.Tags,
			"mimeType":    res.MimeType,
			"content":     res.Content,
		},
	}, nil
}

func handleResourcesRead(ctx context.Context, s *gateway.Server, reqCtx gateway.MCPRequestContext, params json.RawMessage, isDir bool) (map[string]any, *gateway.JSONRPCError) {
	var p struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.URI == "" {
		return nil, &gateway.JSONRPCError{Code: -32602, Message: "uri parameter is required"}
	}

	agentRef, relPath, err := skills.ParseSkillURI(p.URI)
	if err != nil {
		return nil, &gateway.JSONRPCError{Code: -32602, Message: err.Error()}
	}
	sess, rpcErr := resolveVisibleSkillAgent(s, reqCtx, agentRef)
	if rpcErr != nil {
		return nil, rpcErr
	}

	if relPath != "" {
		matchedSkill := ""
		for _, sk := range sess.SnapshotSkills() {
			if relPath == sk.Path || strings.HasPrefix(relPath, sk.Path+"/") {
				matchedSkill = sk.Name
				break
			}
		}
		if matchedSkill == "" {
			return nil, &gateway.JSONRPCError{Code: -32004, Message: "requested skill path is not in published manifest"}
		}
		if err := s.Policy().CheckSkill(sess.AgentID, matchedSkill); err != nil {
			return nil, &gateway.JSONRPCError{Code: -32003, Message: err.Error()}
		}
	}

	res, err := s.Hub().ReadSkill(ctx, sess, relPath, isDir, reqCtx.Trace.Child())
	if err != nil {
		return nil, &gateway.JSONRPCError{Code: -32000, Message: err.Error()}
	}
	if res.Error != "" {
		return nil, &gateway.JSONRPCError{Code: -32004, Message: res.Error}
	}

	if isDir {
		entries := make([]map[string]any, 0, len(res.Entries))
		for _, e := range res.Entries {
			if relPath == "" {
				skip := false
				for _, sk := range sess.SnapshotSkills() {
					if sk.Path == e {
						if err := s.Policy().CheckSkill(sess.AgentID, sk.Name); err != nil {
							skip = true
						}
					}
				}
				if skip {
					continue
				}
			}
			childPath := strings.TrimSuffix(e, "/")
			if relPath != "" {
				childPath = relPath + "/" + childPath
			}
			entries = append(entries, map[string]any{
				"name":  e,
				"isDir": strings.HasSuffix(e, "/"),
				"uri":   fmt.Sprintf("skill://%s/%s", sess.AgentAK, childPath),
			})
		}
		return map[string]any{"uri": p.URI, "entries": entries}, nil
	}

	return map[string]any{
		"contents": []map[string]any{{
			"uri":      p.URI,
			"mimeType": res.MimeType,
			"text":     res.Content,
		}},
	}, nil
}

func resolveVisibleSkillAgent(s *gateway.Server, reqCtx gateway.MCPRequestContext, agentRef string) (*hub.AgentSession, *gateway.JSONRPCError) {
	for _, acc := range s.ResolveAccessList(reqCtx) {
		if !acc.FullAccess {
			continue
		}
		if acc.Session.AgentAK == agentRef || acc.Session.AgentID == agentRef {
			return acc.Session, nil
		}
	}
	return nil, &gateway.JSONRPCError{Code: -32003, Message: "agent not found or not accessible for skill URI"}
}

func handleTasksGet(tm *tasks.Manager, reqCtx gateway.MCPRequestContext, params json.RawMessage) (map[string]any, *gateway.JSONRPCError) {
	if tm == nil {
		return nil, &gateway.JSONRPCError{Code: -32601, Message: "tasks extension not enabled"}
	}
	var p struct {
		TaskID string `json:"taskId"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.TaskID == "" {
		return nil, &gateway.JSONRPCError{Code: -32602, Message: "taskId is required"}
	}
	rec, err := tm.Get(reqCtx.Caller, p.TaskID)
	if err != nil {
		return nil, &gateway.JSONRPCError{Code: -32004, Message: err.Error()}
	}
	return tasks.SummaryView(rec), nil
}

func handleTasksResult(tm *tasks.Manager, reqCtx gateway.MCPRequestContext, params json.RawMessage) (any, *gateway.JSONRPCError) {
	if tm == nil {
		return nil, &gateway.JSONRPCError{Code: -32601, Message: "tasks extension not enabled"}
	}
	var p struct {
		TaskID string `json:"taskId"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.TaskID == "" {
		return nil, &gateway.JSONRPCError{Code: -32602, Message: "taskId is required"}
	}
	rec, err := tm.Get(reqCtx.Caller, p.TaskID)
	if err != nil {
		return nil, &gateway.JSONRPCError{Code: -32004, Message: err.Error()}
	}
	if rec.Status == tasks.StatusWorking {
		return nil, &gateway.JSONRPCError{Code: -32002, Message: "task is still working"}
	}
	if rec.Status == tasks.StatusFailed || rec.Status == tasks.StatusCancelled {
		return nil, &gateway.JSONRPCError{Code: -32000, Message: rec.StatusMessage}
	}
	return rec.Result, nil
}

func handleTasksList(tm *tasks.Manager, reqCtx gateway.MCPRequestContext) (map[string]any, *gateway.JSONRPCError) {
	if tm == nil {
		return nil, &gateway.JSONRPCError{Code: -32601, Message: "tasks extension not enabled"}
	}
	list := tm.List(reqCtx.Caller)
	views := make([]map[string]any, 0, len(list))
	for i := range list {
		views = append(views, tasks.SummaryView(&list[i]))
	}
	return map[string]any{"tasks": views}, nil
}

func handleTasksCancel(tm *tasks.Manager, reqCtx gateway.MCPRequestContext, params json.RawMessage) (map[string]any, *gateway.JSONRPCError) {
	if tm == nil {
		return nil, &gateway.JSONRPCError{Code: -32601, Message: "tasks extension not enabled"}
	}
	var p struct {
		TaskID string `json:"taskId"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.TaskID == "" {
		return nil, &gateway.JSONRPCError{Code: -32602, Message: "taskId is required"}
	}
	rec, err := tm.Cancel(reqCtx.Caller, p.TaskID)
	if err != nil {
		return nil, &gateway.JSONRPCError{Code: -32004, Message: err.Error()}
	}
	return tasks.SummaryView(rec), nil
}
