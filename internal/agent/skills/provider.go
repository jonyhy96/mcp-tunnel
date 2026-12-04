package skills

import (
	"context"
	"encoding/json"
	"path"
	"sync"

	"github.com/mcp-tunnel/mcp-tunnel/pkg/protocol"
	pkgskills "github.com/mcp-tunnel/mcp-tunnel/pkg/skills"
)

// LocalProvider adapts pkg/skills.Manifest to the Agent's skill provider contract
// and provides compatibility tools `list_skills` and `load_skill`.
type LocalProvider struct {
	dirs []string

	mu       sync.RWMutex
	manifest *pkgskills.Manifest
}

// NewLocalProvider scans skillDirs (max depth 4) and builds a published manifest.
func NewLocalProvider(skillDirs []string) (*LocalProvider, error) {
	m, err := pkgskills.ScanDirectories(skillDirs)
	if err != nil {
		return nil, err
	}
	return &LocalProvider{
		dirs:     append([]string(nil), skillDirs...),
		manifest: m,
	}, nil
}

// Refresh rescans skill directories.
func (p *LocalProvider) Refresh() error {
	m, err := pkgskills.ScanDirectories(p.dirs)
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.manifest = m
	p.mu.Unlock()
	return nil
}

// ListSummaries returns lightweight skill metadata for registration and discovery.
func (p *LocalProvider) ListSummaries() []protocol.SkillSummary {
	p.mu.RLock()
	m := p.manifest
	p.mu.RUnlock()
	if m == nil {
		return nil
	}
	return m.Summaries()
}

// ReadSkill reads a published skill file or lists a published skill directory.
func (p *LocalProvider) ReadSkill(relPath string, isDir bool) protocol.SkillResultPayload {
	p.mu.RLock()
	m := p.manifest
	p.mu.RUnlock()
	if m == nil {
		return protocol.SkillResultPayload{Error: "skills manifest not initialized"}
	}
	if isDir {
		entries, err := m.ReadDirectory(relPath)
		if err != nil {
			return protocol.SkillResultPayload{Path: relPath, Error: err.Error()}
		}
		return protocol.SkillResultPayload{Path: relPath, Entries: entries}
	}
	content, mt, err := m.ReadFile(relPath)
	if err != nil {
		return protocol.SkillResultPayload{Path: relPath, Error: err.Error()}
	}
	return protocol.SkillResultPayload{Path: relPath, Content: content, MimeType: mt}
}

// ListTools advertises compatibility tools for MCP clients without native SEP-2640 support.
func (p *LocalProvider) ListTools() []protocol.ToolDef {
	return []protocol.ToolDef{
		{
			Name:        "list_skills",
			Description: "List local host Skills (compatibility tool for clients without native SEP-2640 skills/list).",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
			Annotations: &protocol.ToolAnnotations{ReadOnlyHint: protocol.BoolPtr(true)},
		},
		{
			Name:        "load_skill",
			Description: "Load a local host Skill's SKILL.md or a published reference file by skill name and optional relative file path.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name": map[string]any{"type": "string", "description": "Skill name or relative path (from list_skills)."},
					"file": map[string]any{"type": "string", "description": "Optional published file relative to the skill directory (defaults to SKILL.md)."},
				},
				"required": []string{"name"},
			},
			Annotations: &protocol.ToolAnnotations{ReadOnlyHint: protocol.BoolPtr(true)},
		},
	}
}

// CallSkillTool executes list_skills or load_skill.
func (p *LocalProvider) CallSkillTool(_ context.Context, name string, args map[string]any) (protocol.ToolResultPayload, bool) {
	p.mu.RLock()
	m := p.manifest
	p.mu.RUnlock()

	switch name {
	case "list_skills":
		v := map[string]any{"skills": m.Summaries()}
		b, _ := json.MarshalIndent(v, "", "  ")
		return protocol.ToolResultPayload{
			Content:           []protocol.ContentBlock{{Type: "text", Text: string(b)}},
			StructuredContent: v,
		}, true
	case "load_skill":
		skillName, _ := args["name"].(string)
		entry, ok := m.GetByName(skillName)
		if !ok {
			return protocol.ToolResultPayload{
				Content: []protocol.ContentBlock{{Type: "text", Text: "skill not found: " + skillName}},
				IsError: true,
			}, true
		}
		subFile, _ := args["file"].(string)
		if subFile == "" {
			subFile = "SKILL.md"
		}
		fullVPath := path.Join(entry.RelPath, subFile)
		content, mt, err := m.ReadFile(fullVPath)
		if err != nil {
			return protocol.ToolResultPayload{
				Content: []protocol.ContentBlock{{Type: "text", Text: err.Error()}},
				IsError: true,
			}, true
		}
		v := map[string]any{
			"name":        entry.Name,
			"description": entry.Description,
			"path":        fullVPath,
			"mimeType":    mt,
			"files":       entry.Files,
			"content":     content,
		}
		b, _ := json.MarshalIndent(v, "", "  ")
		return protocol.ToolResultPayload{
			Content:           []protocol.ContentBlock{{Type: "text", Text: string(b)}},
			StructuredContent: v,
		}, true
	default:
		return protocol.ToolResultPayload{}, false
	}
}
