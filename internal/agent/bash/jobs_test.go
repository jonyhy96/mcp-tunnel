package bash

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestJobManagerSyncAsyncCancelAndReconcile(t *testing.T) {
	stateDir := t.TempDir()
	jm, err := NewJobManager(stateDir, nil)
	if err != nil {
		t.Fatalf("NewJobManager: %v", err)
	}
	defer jm.Close()

	res, err := jm.Run(context.Background(), RunRequest{Command: "echo hello-sync", TimeoutSec: 5})
	if err != nil {
		t.Fatalf("sync Run: %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.Output, "hello-sync") {
		t.Fatalf("unexpected sync output: %+v", res)
	}

	ares, err := jm.Run(context.Background(), RunRequest{
		Command:  "echo line1; echo line2; sleep 30",
		Async:    true,
		LeaseSec: 60,
	})
	if err != nil || !ares.Async || ares.JobID == "" {
		t.Fatalf("async Run failed: %+v (%v)", ares, err)
	}

	var poll *PollResponse
	for i := 0; i < 20; i++ {
		poll, err = jm.Poll(ares.JobID, 0, 0, 120)
		if err != nil {
			t.Fatalf("poll: %v", err)
		}
		if strings.Contains(poll.Output, "line2") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(poll.Output, "line1") || !strings.Contains(poll.Output, "line2") {
		t.Fatalf("expected line1 and line2 in poll output, got %q", poll.Output)
	}

	poll2, err := jm.Poll(ares.JobID, poll.NextOffset, 0, 0)
	if err != nil || poll2.Output != "" {
		t.Fatalf("expected empty incremental output, got %q (%v)", poll2.Output, err)
	}

	tailPoll, err := jm.Poll(ares.JobID, 0, 1, 0)
	if err != nil || strings.TrimSpace(tailPoll.Output) != "line2" {
		t.Fatalf("expected tail line2, got %q (%v)", tailPoll.Output, err)
	}

	cancelled, err := jm.Cancel(ares.JobID, "test cancel")
	if err != nil || !cancelled {
		t.Fatalf("cancel failed: cancelled=%v err=%v", cancelled, err)
	}

	// Simulate restart orphan reconciliation with a dead PGID
	fakeMeta := JobMetadata{
		JobID:     "job-orphan-dead",
		Command:   "sleep 1",
		Status:    StatusRunning,
		PID:       999999,
		PGID:      999999,
		StartedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
		LogPath:   filepath.Join(stateDir, "jobs", "job-orphan-dead.log"),
	}
	b, _ := json.Marshal(fakeMeta)
	_ = os.WriteFile(filepath.Join(stateDir, "jobs", "job-orphan-dead.json"), b, 0600)

	jm2, err := NewJobManager(stateDir, nil)
	if err != nil {
		t.Fatalf("reconcile NewJobManager: %v", err)
	}
	defer jm2.Close()

	reconciled, err := jm2.Poll("job-orphan-dead", 0, 0, 0)
	if err != nil || reconciled.Status != StatusOrphanedExited {
		t.Fatalf("expected orphaned_exited, got %+v (%v)", reconciled, err)
	}
}

func TestRegexDenoiserFilter(t *testing.T) {
	f := NewRegexDenoiserFilter()
	var sb strings.Builder
	for i := 0; i < 30; i++ {
		sb.WriteString("\x1b[32mINFO\x1b[0m downloading chunk...\n")
	}
	compressed := f.Filter("npm install", sb.String())
	if !strings.Contains(compressed, "repeated 27 more times") || strings.Contains(compressed, "\x1b[") {
		t.Fatalf("expected ANSI stripped and repeats compressed, got: %q", compressed)
	}
	jsonBlob := `{"items": [` + strings.Repeat(`{"k":"v"},`, 40) + `{"k":"last"}]}`
	if got := f.Filter("curl -s http://example.com", jsonBlob); got != jsonBlob {
		t.Fatalf("JSON output was altered by filter!")
	}
	if got := f.Filter("cat foo > bar", sb.String()); got != sb.String() {
		t.Fatalf("redirect command output should not be altered")
	}
}
