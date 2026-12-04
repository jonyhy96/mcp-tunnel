package protocol

import (
	"encoding/json"
	"time"
)

// Tunnel message types exchanged over the reverse WebSocket connection.
const (
	FrameAuthChallenge = "auth_challenge"
	FrameRegister      = "register"
	FrameRegisterAck   = "register_ack"
	FrameHeartbeat    = "heartbeat"
	FrameHeartbeatAck = "heartbeat_ack"
	FrameToolsUpdate  = "tools_update"
	FrameToolCall     = "tool_call"
	FrameToolChunk    = "tool_chunk"
	FrameToolResult   = "tool_result"
	FrameCancel       = "cancel"
	FrameSkillList    = "skill_list"
	FrameSkillRead    = "skill_read"
	FrameSkillResult  = "skill_result"
	FrameJobList      = "job_list"
	FrameJobCancel    = "job_cancel"
	FrameJobResult    = "job_result"
	FrameError        = "error"
)

// Frame is the top-level envelope for all Gateway <-> Agent messages.
type Frame struct {
	Type        string          `json:"type"`
	RequestID   string          `json:"request_id,omitempty"`
	TraceParent string          `json:"traceparent,omitempty"`
	TraceState  string          `json:"tracestate,omitempty"`
	Timestamp   int64           `json:"ts,omitempty"`
	Payload     json.RawMessage `json:"payload,omitempty"`
}

// NewFrame encodes payload into a typed Frame.
func NewFrame(frameType, reqID string, payload any) (Frame, error) {
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return Frame{}, err
		}
		raw = b
	}
	return Frame{
		Type:      frameType,
		RequestID: reqID,
		Timestamp: time.Now().UnixMilli(),
		Payload:   raw,
	}, nil
}

// DecodePayload unmarshals Frame.Payload into dst.
func (f Frame) DecodePayload(dst any) error {
	if len(f.Payload) == 0 {
		return nil
	}
	return json.Unmarshal(f.Payload, dst)
}

// ToolAnnotations follows MCP ToolAnnotations semantics.
type ToolAnnotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    *bool  `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool  `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
}

// BoolPtr returns a pointer to b.
func BoolPtr(b bool) *bool { return &b }

// IsReadOnly returns true only if ReadOnlyHint is explicitly true and DestructiveHint is not true.
func (a *ToolAnnotations) IsReadOnly() bool {
	if a == nil {
		return false
	}
	if a.DestructiveHint != nil && *a.DestructiveHint {
		return false
	}
	return a.ReadOnlyHint != nil && *a.ReadOnlyHint
}

// IsDestructive returns true if DestructiveHint is explicitly true.
func (a *ToolAnnotations) IsDestructive() bool {
	return a != nil && a.DestructiveHint != nil && *a.DestructiveHint
}

// ToolDef describes a built-in or sub-MCP tool advertised by an Agent.
type ToolDef struct {
	Name        string           `json:"name"`
	Group       string           `json:"group,omitempty"` // empty for built-in core tools; sub-MCP server name otherwise
	Description string           `json:"description,omitempty"`
	InputSchema map[string]any   `json:"inputSchema,omitempty"`
	Annotations *ToolAnnotations `json:"annotations,omitempty"`
}

// SkillSummary is lightweight metadata reported by an Agent on registration.
type SkillSummary struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Path        string   `json:"path"` // relative path inside skill root
	Files       []string `json:"files,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

// AuthChallengePayload is sent by Gateway immediately upon WS upgrade so the Agent
// can prove possession of the Ed25519 private key bound to its agent_ak.
type AuthChallengePayload struct {
	Nonce     string `json:"nonce"`
	Timestamp int64  `json:"ts"`
}

// RegisterPayload is sent by an Agent after signing Gateway's auth_challenge nonce.
type RegisterPayload struct {
	AgentID            string         `json:"agent_id"`
	AgentAK            string         `json:"agent_ak"`
	PublicKey          string         `json:"public_key"`
	ChallengeNonce     string         `json:"challenge_nonce"`
	ChallengeTimestamp int64          `json:"challenge_ts"`
	ChallengeSignature string         `json:"challenge_sig"`
	OS                 string         `json:"os"`
	Arch               string         `json:"arch"`
	Hostname           string         `json:"hostname,omitempty"`
	Version            string         `json:"version,omitempty"`
	HubKey             string         `json:"hub_key,omitempty"`
	OwnerToken         string         `json:"owner_token,omitempty"`
	Capabilities       []string       `json:"capabilities,omitempty"`
	Tools              []ToolDef      `json:"tools,omitempty"`
	SkillSummaries     []SkillSummary `json:"skills,omitempty"`
}

// RegisterAckPayload is returned by Gateway after validating registration.
type RegisterAckPayload struct {
	Accepted      bool   `json:"accepted"`
	ConnID        string `json:"conn_id,omitempty"`
	OwnerSub      string `json:"owner_sub,omitempty"`
	Error         string `json:"error,omitempty"`
	HeartbeatSec  int    `json:"heartbeat_sec,omitempty"`
	GatewayVer    string `json:"gateway_version,omitempty"`
}

// ToolsUpdatePayload lets an Agent push refreshed sub-MCP tool/skill lists dynamically.
type ToolsUpdatePayload struct {
	Tools          []ToolDef      `json:"tools"`
	SkillSummaries []SkillSummary `json:"skills,omitempty"`
}

// HeartbeatPayload carries basic agent health metrics.
type HeartbeatPayload struct {
	ActiveJobs int   `json:"active_jobs"`
	UptimeSec  int64 `json:"uptime_sec"`
}

// ContentBlock represents an MCP tool result content item.
type ContentBlock struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	Data     string `json:"data,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
}

// InputRequiredPayload represents an MCP MRTR / Elicitation confirmation prompt.
type InputRequiredPayload struct {
	Message         string         `json:"message"`
	RequestedSchema map[string]any `json:"requestedSchema,omitempty"`
	Token           string         `json:"token,omitempty"`
	Rule            string         `json:"rule,omitempty"`
	Source          string         `json:"source,omitempty"` // "gateway" or "sub_mcp"
}

// ToolCallPayload dispatches a tool invocation from Gateway to Agent.
type ToolCallPayload struct {
	Tool            string         `json:"tool"`
	Group           string         `json:"group,omitempty"`
	Arguments       map[string]any `json:"arguments,omitempty"`
	CallerSub       string         `json:"caller_sub,omitempty"`
	DelegationToken string         `json:"delegation_token,omitempty"`
	WorkDir         string         `json:"work_dir,omitempty"`
	AllowedPaths    []string       `json:"allowed_paths,omitempty"`
	BlockedPaths    []string       `json:"blocked_paths,omitempty"`
	TimeoutSec      int            `json:"timeout_sec,omitempty"`
	Confirmed       bool           `json:"confirmed,omitempty"`
}

// ToolChunkPayload carries optional streaming output from Agent to Gateway.
type ToolChunkPayload struct {
	Stream string `json:"stream,omitempty"` // stdout / stderr / progress
	Text   string `json:"text,omitempty"`
}

// ToolResultPayload returns tool execution results from Agent to Gateway.
type ToolResultPayload struct {
	Content           []ContentBlock        `json:"content,omitempty"`
	IsError           bool                  `json:"isError,omitempty"`
	StructuredContent any                   `json:"structuredContent,omitempty"`
	InputRequired     *InputRequiredPayload `json:"inputRequired,omitempty"`
	Meta              map[string]any        `json:"_meta,omitempty"`
}

// CancelPayload cancels an in-flight RequestID on the Agent.
type CancelPayload struct {
	TargetRequestID string `json:"target_request_id"`
	Reason          string `json:"reason,omitempty"`
}

// SkillReadPayload requests a skill file or directory listing from an Agent.
type SkillReadPayload struct {
	Path        string `json:"path"`
	IsDirectory bool   `json:"is_directory,omitempty"`
}

// SkillResultPayload returns skill content or directory entries from an Agent.
type SkillResultPayload struct {
	Path     string         `json:"path,omitempty"`
	Content  string         `json:"content,omitempty"`
	MimeType string         `json:"mime_type,omitempty"`
	Entries  []string       `json:"entries,omitempty"`
	Skills   []SkillSummary `json:"skills,omitempty"`
	Error    string         `json:"error,omitempty"`
}

// JobSummary describes a host async bash job for Admin UI monitoring.
type JobSummary struct {
	JobID     string `json:"job_id"`
	AgentAK   string `json:"agent_ak,omitempty"`
	AgentID   string `json:"agent_id,omitempty"`
	Command   string `json:"command"`
	Cwd       string `json:"cwd,omitempty"`
	Status    string `json:"status"`
	PID       int    `json:"pid"`
	PGID      int    `json:"pgid"`
	ExitCode  int    `json:"exit_code"`
	StartedAt string `json:"started_at"`
	UpdatedAt string `json:"updated_at"`
	LeaseEnd  string `json:"lease_end,omitempty"`
}

// JobCancelPayload asks an Agent to cancel an async bash job by ID.
type JobCancelPayload struct {
	JobID string `json:"job_id"`
}

// JobResultPayload returns job listing or cancellation outcome.
type JobResultPayload struct {
	Jobs      []JobSummary `json:"jobs,omitempty"`
	Cancelled bool         `json:"cancelled,omitempty"`
	Error     string       `json:"error,omitempty"`
}

// ErrorPayload conveys protocol-level errors.
type ErrorPayload struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
