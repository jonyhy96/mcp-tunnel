package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Entry captures structured audit & W3C Trace data for every MCP call.
type Entry struct {
	Timestamp   string `json:"timestamp"`
	TraceID     string `json:"trace_id,omitempty"`
	TraceParent string `json:"traceparent,omitempty"`
	CallerSub   string `json:"caller_sub,omitempty"`
	AuthMethod  string `json:"auth_method,omitempty"`
	Method      string `json:"method"`
	Tool        string `json:"tool,omitempty"`
	Group       string `json:"group,omitempty"`
	AgentID     string `json:"agent_id,omitempty"`
	AgentAK     string `json:"agent_ak,omitempty"` // redacted before storing/displaying
	Status      string `json:"status"`             // ok, denied, error, mrtr_required, task_created
	DurationMs  int64  `json:"duration_ms"`
	Error       string `json:"error,omitempty"`
}

// Store retains recent audit/trace events in memory and optionally appends
// them as JSONL to disk for post-mortem analysis and /admin visualization.
type Store struct {
	mu       sync.RWMutex
	maxItems int
	entries  []Entry
	filePath string
}

// NewStore creates a Store keeping up to maxItems recent entries in memory.
func NewStore(dataDir string, maxItems int) *Store {
	if maxItems <= 0 {
		maxItems = 2000
	}
	var fp string
	if dataDir != "" {
		_ = os.MkdirAll(dataDir, 0700)
		fp = filepath.Join(dataDir, "audit.jsonl")
	}
	return &Store{
		maxItems: maxItems,
		entries:  make([]Entry, 0, 128),
		filePath: fp,
	}
}

// Record appends an audit entry safely.
func (s *Store) Record(e Entry) {
	s.mu.Lock()
	s.entries = append(s.entries, e)
	if len(s.entries) > s.maxItems {
		s.entries = s.entries[len(s.entries)-s.maxItems:]
	}
	fp := s.filePath
	s.mu.Unlock()

	if fp != "" {
		if b, err := json.Marshal(e); err == nil {
			if f, err := os.OpenFile(fp, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600); err == nil {
				_, _ = f.Write(append(b, '\n'))
				_ = f.Close()
			}
		}
	}
}

// Query returns matching audit entries newest-first.
func (s *Store) Query(traceID, tool, status string, limit int) []Entry {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	traceID = strings.TrimSpace(traceID)
	tool = strings.TrimSpace(tool)
	status = strings.TrimSpace(status)

	s.mu.RLock()
	defer s.mu.RUnlock()

	capHint := limit
	if len(s.entries) < capHint {
		capHint = len(s.entries)
	}
	out := make([]Entry, 0, capHint)
	for i := len(s.entries) - 1; i >= 0 && len(out) < limit; i-- {
		e := s.entries[i]
		if traceID != "" && e.TraceID != traceID {
			continue
		}
		if tool != "" && !strings.Contains(e.Tool, tool) {
			continue
		}
		if status != "" && e.Status != status {
			continue
		}
		out = append(out, e)
	}
	return out
}
