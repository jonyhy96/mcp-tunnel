package bash

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mcp-tunnel/mcp-tunnel/internal/agent/ak"
	"github.com/mcp-tunnel/mcp-tunnel/pkg/policy"
	"github.com/mcp-tunnel/mcp-tunnel/pkg/protocol"
)

const (
	StatusRunning         = "running"
	StatusCompleted       = "completed"
	StatusFailed          = "failed"
	StatusCancelled       = "cancelled"
	StatusTimedOut        = "timed_out"
	StatusOrphanedRunning = "orphaned_running"
	StatusOrphanedExited  = "orphaned_exited"

	defaultSyncTimeout = 30 * time.Second
	defaultLeaseTTL    = 5 * time.Minute
	MaxSyncOutputBytes = 256 * 1024
)

// JobMetadata is persisted on disk at <jobsDir>/<job_id>.json so jobs survive
// restarts for inspection and orphan reconciliation.
type JobMetadata struct {
	JobID     string    `json:"job_id"`
	Command   string    `json:"command"`
	Cwd       string    `json:"cwd,omitempty"`
	Status    string    `json:"status"`
	PID       int       `json:"pid"`
	PGID      int       `json:"pgid"`
	ExitCode  int       `json:"exit_code"`
	StartedAt time.Time `json:"started_at"`
	UpdatedAt time.Time `json:"updated_at"`
	LeaseEnd  time.Time `json:"lease_end,omitempty"`
	LogPath   string    `json:"log_path"`
	Error     string    `json:"error,omitempty"`
}

type managedJob struct {
	meta   JobMetadata
	cmd    *exec.Cmd
	cancel context.CancelFunc
	done   chan struct{}
}

// JobManager manages synchronous and asynchronous host Bash jobs with process
// group isolation, lease renewal, incremental log polling, and orphan reconciliation.
type JobManager struct {
	jobsDir string
	filter  OutputFilter

	mu       sync.RWMutex
	jobs     map[string]*managedJob
	stopOnce sync.Once
	stopCh   chan struct{}
}

// NewJobManager initializes a JobManager rooted at <stateDir>/jobs and reconciles
// any leftover persisted jobs from a previous agent run.
func NewJobManager(stateDir string, filter OutputFilter) (*JobManager, error) {
	if stateDir == "" {
		stateDir = ak.DefaultStateDir()
	}
	jobsDir := filepath.Join(stateDir, "jobs")
	if err := os.MkdirAll(jobsDir, 0700); err != nil {
		return nil, fmt.Errorf("create jobs dir: %w", err)
	}
	jm := &JobManager{
		jobsDir: jobsDir,
		filter:  filter,
		jobs:    make(map[string]*managedJob),
		stopCh:  make(chan struct{}),
	}
	if err := jm.Reconcile(); err != nil {
		return nil, err
	}
	go jm.leaseReaper()
	return jm, nil
}

// SetOutputFilter updates the optional output compression filter.
func (jm *JobManager) SetOutputFilter(f OutputFilter) {
	jm.mu.Lock()
	jm.filter = f
	jm.mu.Unlock()
}

// ApplyFilter runs the active OutputFilter (if any) on output.
func (jm *JobManager) ApplyFilter(command, output string) string {
	jm.mu.RLock()
	f := jm.filter
	jm.mu.RUnlock()
	if f == nil {
		return output
	}
	return f.Filter(command, output)
}

// Close stops background lease reaping.
func (jm *JobManager) Close() {
	jm.stopOnce.Do(func() {
		close(jm.stopCh)
	})
}

// ActiveCount returns the number of currently running jobs.
func (jm *JobManager) ActiveCount() int {
	jm.mu.RLock()
	defer jm.mu.RUnlock()
	n := 0
	for _, j := range jm.jobs {
		if j.meta.Status == StatusRunning || j.meta.Status == StatusOrphanedRunning {
			n++
		}
	}
	return n
}

// Reconcile loads persisted job metadata from disk and checks whether previously
// running process groups are still alive or have exited while the agent was down.
func (jm *JobManager) Reconcile() error {
	entries, err := os.ReadDir(jm.jobsDir)
	if err != nil {
		return err
	}
	jm.mu.Lock()
	defer jm.mu.Unlock()

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		full := filepath.Join(jm.jobsDir, e.Name())
		b, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		var meta JobMetadata
		if err := json.Unmarshal(b, &meta); err != nil || meta.JobID == "" {
			continue
		}
		if _, exists := jm.jobs[meta.JobID]; exists {
			continue
		}

		if meta.Status == StatusRunning || meta.Status == StatusOrphanedRunning {
			if meta.PGID > 0 && isProcessGroupAlive(meta.PGID) {
				meta.Status = StatusOrphanedRunning
			} else {
				meta.Status = StatusOrphanedExited
			}
			meta.UpdatedAt = time.Now().UTC()
			_ = jm.persistLocked(meta)
		}

		done := make(chan struct{})
		close(done)
		jm.jobs[meta.JobID] = &managedJob{meta: meta, done: done}
	}
	return nil
}

func isProcessGroupAlive(pgid int) bool {
	if pgid <= 0 {
		return false
	}
	err := syscall.Kill(-pgid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// KillProcessGroup sends SIGKILL to an entire Unix process group (-pgid).
func KillProcessGroup(pgid int) error {
	if pgid <= 0 {
		return nil
	}
	err := syscall.Kill(-pgid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}

func (jm *JobManager) leaseReaper() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-jm.stopCh:
			return
		case now := <-ticker.C:
			var expired []string
			jm.mu.RLock()
			for id, mj := range jm.jobs {
				if (mj.meta.Status == StatusRunning || mj.meta.Status == StatusOrphanedRunning) &&
					!mj.meta.LeaseEnd.IsZero() && now.After(mj.meta.LeaseEnd) {
					expired = append(expired, id)
				}
			}
			jm.mu.RUnlock()
			for _, id := range expired {
				_, _ = jm.Cancel(id, "lease expired")
			}
		}
	}
}

func (jm *JobManager) persistLocked(meta JobMetadata) error {
	b, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	dst := filepath.Join(jm.jobsDir, meta.JobID+".json")
	tmp := dst + ".tmp." + protocol.RandomHex(4)
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// RunRequest configures a run_bash invocation.
type RunRequest struct {
	Command      string
	Cwd          string
	TimeoutSec   int
	Async        bool
	AutoAsync    bool
	LeaseSec     int
	WorkDir      string
	AllowedPaths []string
	BlockedPaths []string
}

// RunResponse is returned by Run.
type RunResponse struct {
	Async    bool   `json:"async"`
	JobID    string `json:"job_id,omitempty"`
	Status   string `json:"status"`
	ExitCode int    `json:"exit_code"`
	Output   string `json:"output"`
	LeaseEnd string `json:"lease_end,omitempty"`
}

// Run executes a shell command synchronously or asynchronously.
func (jm *JobManager) Run(ctx context.Context, req RunRequest) (*RunResponse, error) {
	if strings.TrimSpace(req.Command) == "" {
		return nil, errors.New("command is required")
	}

	cwd := req.Cwd
	if cwd == "" {
		cwd = req.WorkDir
	}
	if cwd != "" {
		if err := policy.ValidatePathScope(cwd, req.WorkDir, req.AllowedPaths, req.BlockedPaths); err != nil {
			return nil, err
		}
	}

	timeout := defaultSyncTimeout
	if req.TimeoutSec > 0 {
		timeout = time.Duration(req.TimeoutSec) * time.Second
	}

	if req.Async || req.AutoAsync {
		lease := defaultLeaseTTL
		if req.LeaseSec > 0 {
			lease = time.Duration(req.LeaseSec) * time.Second
		}
		mj, err := jm.startAsyncJob(req.Command, cwd, lease)
		if err != nil {
			return nil, err
		}

		if req.Async {
			jm.mu.RLock()
			meta := mj.meta
			jm.mu.RUnlock()
			return &RunResponse{
				Async:    true,
				JobID:    meta.JobID,
				Status:   meta.Status,
				LeaseEnd: meta.LeaseEnd.Format(time.RFC3339),
				Output:   fmt.Sprintf("Started async bash job %s (pid=%d, pgid=%d).", meta.JobID, meta.PID, meta.PGID),
			}, nil
		}

		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case <-mj.done:
			pollRes, err := jm.Poll(mj.meta.JobID, 0, 0, 0)
			if err != nil {
				return nil, err
			}
			return &RunResponse{
				Async:    false,
				JobID:    mj.meta.JobID,
				Status:   pollRes.Status,
				ExitCode: pollRes.ExitCode,
				Output:   jm.ApplyFilter(req.Command, pollRes.Output),
			}, nil
		case <-timer.C:
			jm.mu.RLock()
			meta := mj.meta
			jm.mu.RUnlock()
			return &RunResponse{
				Async:    true,
				JobID:    meta.JobID,
				Status:   meta.Status,
				LeaseEnd: meta.LeaseEnd.Format(time.RFC3339),
				Output:   fmt.Sprintf("Command exceeded sync timeout (%s) and transitioned to async job %s.", timeout, meta.JobID),
			}, nil
		case <-ctx.Done():
			_, _ = jm.Cancel(mj.meta.JobID, "request cancelled")
			return nil, ctx.Err()
		}
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.Command("bash", "-c", req.Command)
	if cwd != "" {
		cmd.Dir = cwd
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var outBuf bytes.Buffer
	cmd.Stdout = NewLimitedWriter(&outBuf, MaxSyncOutputBytes)
	cmd.Stderr = NewLimitedWriter(&outBuf, MaxSyncOutputBytes)

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start bash: %w", err)
	}
	pgid := cmd.Process.Pid

	waitDone := make(chan error, 1)
	go func() { waitDone <- cmd.Wait() }()

	var waitErr error
	status := StatusCompleted
	select {
	case waitErr = <-waitDone:
	case <-runCtx.Done():
		_ = KillProcessGroup(pgid)
		waitErr = <-waitDone
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			status = StatusTimedOut
		} else {
			status = StatusCancelled
		}
	}

	exitCode := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
		if status == StatusCompleted {
			status = StatusFailed
		}
	}

	return &RunResponse{
		Async:    false,
		Status:   status,
		ExitCode: exitCode,
		Output:   jm.ApplyFilter(req.Command, outBuf.String()),
	}, nil
}

func (jm *JobManager) startAsyncJob(command, cwd string, lease time.Duration) (*managedJob, error) {
	jobID := "job-" + protocol.RandomHex(8)
	logPath := filepath.Join(jm.jobsDir, jobID+".log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return nil, fmt.Errorf("open job log: %w", err)
	}

	jobCtx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(jobCtx, "bash", "-c", command)
	if cwd != "" {
		cmd.Dir = cwd
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = logFile
	cmd.Stderr = logFile

	if err := cmd.Start(); err != nil {
		cancel()
		_ = logFile.Close()
		return nil, fmt.Errorf("start async bash job: %w", err)
	}

	now := time.Now().UTC()
	meta := JobMetadata{
		JobID:     jobID,
		Command:   command,
		Cwd:       cwd,
		Status:    StatusRunning,
		PID:       cmd.Process.Pid,
		PGID:      cmd.Process.Pid,
		StartedAt: now,
		UpdatedAt: now,
		LeaseEnd:  now.Add(lease),
		LogPath:   logPath,
	}

	mj := &managedJob{
		meta:   meta,
		cmd:    cmd,
		cancel: cancel,
		done:   make(chan struct{}),
	}

	jm.mu.Lock()
	jm.jobs[jobID] = mj
	_ = jm.persistLocked(meta)
	jm.mu.Unlock()

	go func() {
		defer close(mj.done)
		defer logFile.Close()
		err := cmd.Wait()

		jm.mu.Lock()
		defer jm.mu.Unlock()
		if mj.meta.Status == StatusRunning {
			if err != nil {
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) {
					mj.meta.ExitCode = exitErr.ExitCode()
				} else {
					mj.meta.ExitCode = -1
				}
				mj.meta.Status = StatusFailed
				mj.meta.Error = err.Error()
			} else {
				mj.meta.ExitCode = 0
				mj.meta.Status = StatusCompleted
			}
		}
		mj.meta.UpdatedAt = time.Now().UTC()
		_ = jm.persistLocked(mj.meta)
	}()

	return mj, nil
}

// PollResponse carries incremental log output and job status.
type PollResponse struct {
	JobID      string `json:"job_id"`
	Status     string `json:"status"`
	ExitCode   int    `json:"exit_code"`
	Offset     int64  `json:"offset"`
	NextOffset int64  `json:"next_offset"`
	TotalBytes int64  `json:"total_bytes"`
	Output     string `json:"output"`
	LeaseEnd   string `json:"lease_end,omitempty"`
}

// Poll reads incremental output from offset (or last tailLines) and optionally renews the job lease.
func (jm *JobManager) Poll(jobID string, offset int64, tailLines int, leaseSec int) (*PollResponse, error) {
	jm.mu.Lock()
	mj, ok := jm.jobs[jobID]
	if !ok {
		jm.mu.Unlock()
		return nil, fmt.Errorf("job %q not found", jobID)
	}
	if leaseSec > 0 && (mj.meta.Status == StatusRunning || mj.meta.Status == StatusOrphanedRunning) {
		mj.meta.LeaseEnd = time.Now().UTC().Add(time.Duration(leaseSec) * time.Second)
		mj.meta.UpdatedAt = time.Now().UTC()
		_ = jm.persistLocked(mj.meta)
	}
	if mj.meta.Status == StatusOrphanedRunning && !isProcessGroupAlive(mj.meta.PGID) {
		mj.meta.Status = StatusOrphanedExited
		mj.meta.UpdatedAt = time.Now().UTC()
		_ = jm.persistLocked(mj.meta)
	}
	meta := mj.meta
	jm.mu.Unlock()

	data, totalBytes, err := readLogSlice(meta.LogPath, offset, tailLines)
	if err != nil {
		return nil, err
	}

	nextOff := offset + int64(len(data))
	if tailLines > 0 {
		nextOff = totalBytes
	}

	res := &PollResponse{
		JobID:      meta.JobID,
		Status:     meta.Status,
		ExitCode:   meta.ExitCode,
		Offset:     offset,
		NextOffset: nextOff,
		TotalBytes: totalBytes,
		Output:     string(data),
	}
	if !meta.LeaseEnd.IsZero() {
		res.LeaseEnd = meta.LeaseEnd.Format(time.RFC3339)
	}
	return res, nil
}

func readLogSlice(logPath string, offset int64, tailLines int) ([]byte, int64, error) {
	f, err := os.Open(logPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, nil
		}
		return nil, 0, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	total := info.Size()

	if tailLines > 0 {
		start := int64(0)
		if total > 512*1024 {
			start = total - 512*1024
		}
		if _, err := f.Seek(start, io.SeekStart); err != nil {
			return nil, total, err
		}
		buf, err := io.ReadAll(f)
		if err != nil {
			return nil, total, err
		}
		lines := strings.Split(string(buf), "\n")
		if len(lines) > 0 && lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		if len(lines) > tailLines {
			lines = lines[len(lines)-tailLines:]
		}
		if len(lines) == 0 {
			return nil, total, nil
		}
		return []byte(strings.Join(lines, "\n") + "\n"), total, nil
	}

	if offset < 0 {
		offset = 0
	}
	if offset >= total {
		return nil, total, nil
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, total, err
	}
	buf, err := io.ReadAll(io.LimitReader(f, MaxSyncOutputBytes))
	if err != nil {
		return nil, total, err
	}
	return buf, total, nil
}

// Cancel sends SIGKILL to the entire process group of jobID.
func (jm *JobManager) Cancel(jobID, reason string) (bool, error) {
	jm.mu.Lock()
	mj, ok := jm.jobs[jobID]
	if !ok {
		jm.mu.Unlock()
		return false, fmt.Errorf("job %q not found", jobID)
	}
	pgid := mj.meta.PGID
	cancelFn := mj.cancel
	alreadyDone := mj.meta.Status != StatusRunning && mj.meta.Status != StatusOrphanedRunning
	if !alreadyDone {
		mj.meta.Status = StatusCancelled
		if reason != "" {
			mj.meta.Error = reason
		}
		mj.meta.UpdatedAt = time.Now().UTC()
		_ = jm.persistLocked(mj.meta)
	}
	jm.mu.Unlock()

	if alreadyDone {
		return false, nil
	}
	_ = KillProcessGroup(pgid)
	if cancelFn != nil {
		cancelFn()
	}
	if mj.done != nil {
		select {
		case <-mj.done:
		case <-time.After(500 * time.Millisecond):
		}
	}
	return true, nil
}

// List returns all known jobs sorted newest-first.
func (jm *JobManager) List() []protocol.JobSummary {
	jm.mu.RLock()
	defer jm.mu.RUnlock()
	out := make([]protocol.JobSummary, 0, len(jm.jobs))
	for _, mj := range jm.jobs {
		m := mj.meta
		js := protocol.JobSummary{
			JobID:     m.JobID,
			Command:   m.Command,
			Cwd:       m.Cwd,
			Status:    m.Status,
			PID:       m.PID,
			PGID:      m.PGID,
			ExitCode:  m.ExitCode,
			StartedAt: m.StartedAt.Format(time.RFC3339),
			UpdatedAt: m.UpdatedAt.Format(time.RFC3339),
		}
		if !m.LeaseEnd.IsZero() {
			js.LeaseEnd = m.LeaseEnd.Format(time.RFC3339)
		}
		out = append(out, js)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].StartedAt > out[j].StartedAt
	})
	return out
}

// LimitedWriter caps bytes written to an underlying bytes.Buffer.
type LimitedWriter struct {
	w         *bytes.Buffer
	max       int
	truncated bool
}

// NewLimitedWriter wraps buf with a max byte cap.
func NewLimitedWriter(buf *bytes.Buffer, max int) *LimitedWriter {
	return &LimitedWriter{w: buf, max: max}
}

func (l *LimitedWriter) Write(p []byte) (int, error) {
	rem := l.max - l.w.Len()
	if rem <= 0 {
		if !l.truncated {
			l.truncated = true
			l.w.WriteString("\n...[output truncated]...")
		}
		return len(p), nil
	}
	if len(p) > rem {
		l.w.Write(p[:rem])
		l.truncated = true
		l.w.WriteString("\n...[output truncated]...")
		return len(p), nil
	}
	return l.w.Write(p)
}
