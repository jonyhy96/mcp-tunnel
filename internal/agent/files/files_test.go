package files

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileToolsAtomicModeAppendChunkAndReplace(t *testing.T) {
	dir := t.TempDir()
	scope := Scope{WorkDir: dir, AllowedPaths: []string{dir}}

	target := filepath.Join(dir, "script.sh")
	if _, err := Write(map[string]any{
		"path":    target,
		"content": "#!/bin/sh\necho one\necho two\n",
		"mode":    "0755",
	}, scope); err != nil {
		t.Fatalf("Write: %v", err)
	}

	if _, err := StrReplace(map[string]any{
		"path":    target,
		"old_str": "echo two",
		"new_str": "echo TWO",
	}, scope); err != nil {
		t.Fatalf("StrReplace: %v", err)
	}
	st, _ := os.Stat(target)
	if st.Mode().Perm() != 0755 {
		t.Fatalf("expected mode 0755 preserved, got %04o", st.Mode().Perm())
	}

	readRes, err := Read(map[string]any{"path": target, "start_line": 2, "end_line": 3}, scope)
	if err != nil {
		t.Fatalf("Read lines: %v", err)
	}
	content := readRes["content"].(string)
	if !strings.Contains(content, "2: echo one") || !strings.Contains(content, "3: echo TWO") {
		t.Fatalf("unexpected numbered lines: %q", content)
	}

	binPath := filepath.Join(dir, "blob.bin")
	chunk1 := base64.StdEncoding.EncodeToString([]byte{0x01, 0x02, 0x03})
	chunk2 := base64.StdEncoding.EncodeToString([]byte{0x04, 0x05})
	if _, err := Write(map[string]any{"path": binPath, "content": chunk1, "base64": true}, scope); err != nil {
		t.Fatalf("write chunk1: %v", err)
	}
	if _, err := Write(map[string]any{"path": binPath, "content": chunk2, "base64": true, "append": true}, scope); err != nil {
		t.Fatalf("append chunk2: %v", err)
	}

	binRead, err := Read(map[string]any{"path": binPath, "offset": 2, "length": 3, "base64": true}, scope)
	if err != nil {
		t.Fatalf("read base64 chunk: %v", err)
	}
	rawBytes, err := base64.StdEncoding.DecodeString(binRead["content"].(string))
	if err != nil || string(rawBytes) != string([]byte{0x03, 0x04, 0x05}) {
		t.Fatalf("unexpected binary chunk: %x (%v)", rawBytes, err)
	}

	if _, err := Read(map[string]any{"path": "/etc/hosts"}, scope); err == nil {
		t.Fatal("expected read outside allowed_paths to fail")
	}

	listRes, err := List(map[string]any{"path": dir}, scope)
	if err != nil || listRes["count"].(int) != 2 {
		t.Fatalf("List failed: %+v (%v)", listRes, err)
	}
}
