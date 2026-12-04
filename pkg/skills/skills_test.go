package skills

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFrontmatterBlockScalarsAndLists(t *testing.T) {
	md := `---
name: deploy-helper
description: >-
  Guides zero-downtime
  rolling deployments
  safely.
notes: |
  line one
  line two
tags:
  - ops
  - "kubernetes"
---
# Body heading
`
	fm, body := ParseFrontmatter(md)
	if fm.Name != "deploy-helper" {
		t.Fatalf("unexpected name: %q", fm.Name)
	}
	if fm.Description != "Guides zero-downtime rolling deployments safely." {
		t.Fatalf("unexpected folded description: %q", fm.Description)
	}
	if fm.Extra["notes"] != "line one\nline two" {
		t.Fatalf("unexpected literal block scalar: %q", fm.Extra["notes"])
	}
	if len(fm.Tags) != 2 || fm.Tags[0] != "ops" || fm.Tags[1] != "kubernetes" {
		t.Fatalf("unexpected tags: %+v", fm.Tags)
	}
	if !strings.Contains(body, "# Body heading") {
		t.Fatalf("unexpected body: %q", body)
	}
}

func TestSkillScannerDepthTraversalAndSymlinkGuards(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secretFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("TOP_SECRET"), 0600); err != nil {
		t.Fatalf("write secret: %v", err)
	}

	// Valid skill at depth 1
	skillDir := filepath.Join(root, "git-ops")
	if err := os.MkdirAll(filepath.Join(skillDir, "references"), 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("---\nname: git-ops\ndescription: Git workflow\n---\n# Git Ops\n"), 0644); err != nil {
		t.Fatalf("write SKILL.md: %v", err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "references", "guide.md"), []byte("Guide content"), 0644); err != nil {
		t.Fatalf("write guide.md: %v", err)
	}
	// Hidden file inside skill (must NOT be published!)
	if err := os.WriteFile(filepath.Join(skillDir, ".env"), []byte("API_KEY=leak"), 0600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	// Symlink escaping skill directory (must NOT be published!)
	_ = os.Symlink(secretFile, filepath.Join(skillDir, "escape.txt"))

	// Skill nested deeper than MaxScanDepth (depth 5 -> must NOT be indexed!)
	deepDir := filepath.Join(root, "a", "b", "c", "d", "too-deep")
	if err := os.MkdirAll(deepDir, 0755); err != nil {
		t.Fatalf("mkdir deep: %v", err)
	}
	if err := os.WriteFile(filepath.Join(deepDir, "SKILL.md"), []byte("---\nname: too-deep\n---\n"), 0644); err != nil {
		t.Fatalf("write deep SKILL.md: %v", err)
	}

	manifest, err := ScanDirectories([]string{root})
	if err != nil {
		t.Fatalf("ScanDirectories: %v", err)
	}
	sums := manifest.Summaries()
	if len(sums) != 1 || sums[0].Name != "git-ops" {
		t.Fatalf("expected only git-ops indexed, got %+v", sums)
	}

	// Valid reads succeed
	content, mt, err := manifest.ReadFile("git-ops/SKILL.md")
	if err != nil || !strings.Contains(content, "# Git Ops") || !strings.Contains(mt, "markdown") {
		t.Fatalf("read SKILL.md failed: err=%v mt=%q content=%q", err, mt, content)
	}
	guide, _, err := manifest.ReadFile("git-ops/references/guide.md")
	if err != nil || guide != "Guide content" {
		t.Fatalf("read guide.md failed: %v %q", err, guide)
	}
	entries, err := manifest.ReadDirectory("git-ops")
	if err != nil {
		t.Fatalf("ReadDirectory: %v", err)
	}
	for _, e := range entries {
		if e == ".env" || e == "escape.txt" {
			t.Fatalf("forbidden entry leaked into directory listing: %q", e)
		}
	}

	// Path traversal, hidden file, symlink escape, and unpublished probe ALL rejected!
	for _, bad := range []string{
		"git-ops/../secret.txt",
		"../secret.txt",
		"git-ops/.env",
		"git-ops/escape.txt",
		"git-ops/nonexistent.md",
		"a/b/c/d/too-deep/SKILL.md",
	} {
		if _, _, err := manifest.ReadFile(bad); err == nil {
			t.Fatalf("expected ReadFile(%q) to be rejected", bad)
		}
	}

	// URI parser checks
	ag, p, err := ParseSkillURI("skill://ak1234/git-ops/references/guide.md")
	if err != nil || ag != "ak1234" || p != "git-ops/references/guide.md" {
		t.Fatalf("ParseSkillURI failed: ag=%q p=%q err=%v", ag, p, err)
	}
	if _, _, err := ParseSkillURI("skill://ak1234/git-ops/../../etc/passwd"); err == nil {
		t.Fatal("expected traversal URI rejected")
	}
}
