package tasks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/mcp-tunnel/mcp-tunnel/internal/gateway/hub"
	"github.com/mcp-tunnel/mcp-tunnel/pkg/protocol"
)

const (
	StatusWorking   = "working"
	StatusCompleted = "completed"
	StatusFailed    = "failed"
	StatusCancelled = "cancelled"

	DefaultSyncBudget = 8 * time.Second
	DefaultTTL        = 1 * time.Hour
)

// Record is persisted to disk so completed/failed/cancelled tasks remain queryable across restarts.
type Record struct {
	TaskID        string         `json:"taskId"`
	OwnerSub      string         `json:"ownerSub"`
	Tool          string         `json:"tool"`
	TraceID       string         `json:"traceId,omitempty"`
	Status        string         `json:"status"`
	StatusMessage string         `json:"statusMessage,omitempty"`
	CreatedAt     string         `json:"createdAt"`
	LastUpdatedAt string         `json:"lastUpdatedAt"`
	TTLMs         int64          `json:"ttl"`
	Result        map[string]any `json:"result,omitempty"`
	Error         string         `json:"error,omitempty"`
}

// RunOptions carries caller and trace metadata for a task-wrapped tool call.
type RunOptions struct {
	OwnerSub    string
	ToolName    string
	TraceID     string
	ForceTask   bool
	FormatResult func(protocol.ToolResultPayload) map[string]any
}

// Manager orchestrates MCP Tasks with sync budget promotion, disk persistence,
// cancellation propagation, and per-caller isolation.
type Manager struct {
	syncBudget time.Duration
	storePath  string

	mu      sync.RWMutex
	tasks   map[string]*Record
	cancels map[string]context.CancelFunc
}

// NewManager creates a Manager and restores persisted task state from dataDir/tasks.json.
func NewManager(dataDir string, syncBudget time.Duration) (*Manager, error) {
	if syncBudget <= 0 {
		syncBudget = DefaultSyncBudget
	}
	var storePath string
	if dataDir != "" {
		if err := os.MkdirAll(dataDir, 0700); err != nil {
			return nil, err
		}
		storePath = filepath.Join(dataDir, "tasks.json")
	}
	tm := &Manager{
		syncBudget: syncBudget,
		storePath:  storePath,
		tasks:      make(map[string]*Record),
		cancels:    make(map[string]context.CancelFunc),
	}
	if err := tm.load(); err != nil {
		return nil, err
	}
	return tm, nil
}

func (tm *Manager) load() error {
	if tm.storePath == "" {
		return nil
	}
	b, err := os.ReadFile(tm.storePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var loaded []*Record
	if err := json.Unmarshal(b, &loaded); err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	dirty := false
	for _, rec := range loaded {
		if rec == nil || rec.TaskID == "" {
			continue
		}
		if rec.Status == StatusWorking {
			rec.Status = StatusFailed
			rec.StatusMessage = "gateway restarted while task was in progress"
			rec.Error = rec.StatusMessage
			rec.LastUpdatedAt = now
			dirty = true
		}
		tm.tasks[rec.TaskID] = rec
	}
	if dirty {
		_ = tm.persistLocked()
	}
	return nil
}

func (tm *Manager) persistLocked() error {
	if tm.storePath == "" {
		return nil
	}
	list := make([]*Record, 0, len(tm.tasks))
	for _, rec := range tm.tasks {
		list = append(list, rec)
	}
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := tm.storePath + ".tmp." + protocol.RandomHex(4)
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, tm.storePath)
}

// Run executes execFn within the sync budget; if it completes in time (and ForceTask is false),
// returns the formatted tool result directly. Otherwise promotes to a persisted background MCP Task.
func (tm *Manager) Run(ctx context.Context, opts RunOptions, execFn func(execCtx context.Context) (protocol.ToolResultPayload, error)) (any, error) {
	taskID := "task-" + protocol.RandomHex(12)
	bgCtx, bgCancel := context.WithTimeout(context.Background(), 30*time.Minute)

	type outcome struct {
		res protocol.ToolResultPayload
		err error
	}
	doneCh := make(chan outcome, 1)

	now := time.Now().UTC().Format(time.RFC3339)
	rec := &Record{
		TaskID:        taskID,
		OwnerSub:      opts.OwnerSub,
		Tool:          opts.ToolName,
		TraceID:       opts.TraceID,
		Status:        StatusWorking,
		CreatedAt:     now,
		LastUpdatedAt: now,
		TTLMs:         DefaultTTL.Milliseconds(),
	}

	var promoted bool
	var promoMu sync.Mutex

	go func() {
		res, err := execFn(bgCtx)
		doneCh <- outcome{res: res, err: err}

		promoMu.Lock()
		isPromoted := promoted
		promoMu.Unlock()
		if !isPromoted {
			bgCancel()
			return
		}

		tm.mu.Lock()
		defer tm.mu.Unlock()
		delete(tm.cancels, taskID)
		bgCancel()
		if r, ok := tm.tasks[taskID]; ok && r.Status == StatusWorking {
			r.LastUpdatedAt = time.Now().UTC().Format(time.RFC3339)
			if err != nil {
				if errors.Is(err, context.Canceled) {
					r.Status = StatusCancelled
					r.StatusMessage = "task cancelled"
				} else {
					r.Status = StatusFailed
					r.StatusMessage = err.Error()
					r.Error = err.Error()
				}
			} else {
				r.Status = StatusCompleted
				r.Result = opts.FormatResult(res)
			}
			_ = tm.persistLocked()
		}
	}()

	promote := func() map[string]any {
		promoMu.Lock()
		promoted = true
		promoMu.Unlock()

		tm.mu.Lock()
		tm.tasks[taskID] = rec
		tm.cancels[taskID] = bgCancel
		_ = tm.persistLocked()
		snap := *rec
		tm.mu.Unlock()

		select {
		case out := <-doneCh:
			tm.mu.Lock()
			delete(tm.cancels, taskID)
			if r, ok := tm.tasks[taskID]; ok && r.Status == StatusWorking {
				r.LastUpdatedAt = time.Now().UTC().Format(time.RFC3339)
				if out.err != nil {
					r.Status = StatusFailed
					r.Error = out.err.Error()
					r.StatusMessage = out.err.Error()
				} else {
					r.Status = StatusCompleted
					r.Result = opts.FormatResult(out.res)
				}
				_ = tm.persistLocked()
				snap = *r
			}
			tm.mu.Unlock()
		default:
		}

		return map[string]any{"task": SummaryView(&snap)}
	}

	if opts.ForceTask {
		return promote(), nil
	}

	timer := time.NewTimer(tm.syncBudget)
	defer timer.Stop()

	select {
	case out := <-doneCh:
		bgCancel()
		if out.err != nil {
			return nil, out.err
		}
		return opts.FormatResult(out.res), nil
	case <-timer.C:
		return promote(), nil
	case <-ctx.Done():
		bgCancel()
		return nil, ctx.Err()
	}
}

// SummaryView converts a Record into the standard MCP Task JSON shape.
func SummaryView(r *Record) map[string]any {
	m := map[string]any{
		"taskId":        r.TaskID,
		"status":        r.Status,
		"tool":          r.Tool,
		"createdAt":     r.CreatedAt,
		"lastUpdatedAt": r.LastUpdatedAt,
		"ttl":           r.TTLMs,
	}
	if r.StatusMessage != "" {
		m["statusMessage"] = r.StatusMessage
	}
	if r.TraceID != "" {
		m["traceId"] = r.TraceID
	}
	return m
}

func (tm *Manager) Get(caller hub.CallerContext, taskID string) (*Record, error) {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	rec, ok := tm.tasks[taskID]
	if !ok || (!caller.IsAdmin && rec.OwnerSub != caller.Subject) {
		return nil, fmt.Errorf("task %q not found", taskID)
	}
	cp := *rec
	return &cp, nil
}

func (tm *Manager) List(caller hub.CallerContext) []Record {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	out := make([]Record, 0, len(tm.tasks))
	for _, rec := range tm.tasks {
		if !caller.IsAdmin && rec.OwnerSub != caller.Subject {
			continue
		}
		out = append(out, *rec)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out
}

func (tm *Manager) Cancel(caller hub.CallerContext, taskID string) (*Record, error) {
	tm.mu.Lock()
	rec, ok := tm.tasks[taskID]
	if !ok || (!caller.IsAdmin && rec.OwnerSub != caller.Subject) {
		tm.mu.Unlock()
		return nil, fmt.Errorf("task %q not found", taskID)
	}
	cancelFn := tm.cancels[taskID]
	delete(tm.cancels, taskID)
	if rec.Status == StatusWorking {
		rec.Status = StatusCancelled
		rec.StatusMessage = "cancelled by caller"
		rec.LastUpdatedAt = time.Now().UTC().Format(time.RFC3339)
		_ = tm.persistLocked()
	}
	cp := *rec
	tm.mu.Unlock()

	if cancelFn != nil {
		cancelFn()
	}
	return &cp, nil
}
