package skills

import (
	"errors"
	"fmt"
	"io/fs"
	"mime"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mcp-tunnel/mcp-tunnel/pkg/protocol"
)

const (
	MaxScanDepth     = 4
	MaxSkillFileSize = 1 * 1024 * 1024 // 1 MiB
)

// SkillEntry represents a single discovered and validated local skill.
type SkillEntry struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	RelPath     string   `json:"path"`  // slash-normalized path relative to virtual root, e.g. "git-helper"
	Files       []string `json:"files"` // published relative file paths inside the skill
	RootDir     string   `json:"-"`     // canonical absolute directory of this skill on disk
}

// Manifest holds an immutable allowlisted index of discovered skills and their published files.
// Only paths explicitly recorded in the manifest may be read, preventing traversal and
// unpublished file probing.
type Manifest struct {
	skillsByName map[string]SkillEntry
	skillsByPath map[string]SkillEntry
	filesByPath  map[string]string   // virtual rel path ("skillA/SKILL.md") -> canonical disk path
	dirsByPath   map[string][]string // virtual dir rel path ("skillA" or "skillA/refs") -> sorted entry names
	ordered      []SkillEntry
}

// ScanDirectories scans one or more local directories for SKILL.md files (max depth 4)
// and builds a strict published Manifest.
func ScanDirectories(dirs []string) (*Manifest, error) {
	m := &Manifest{
		skillsByName: make(map[string]SkillEntry),
		skillsByPath: make(map[string]SkillEntry),
		filesByPath:  make(map[string]string),
		dirsByPath:   make(map[string][]string),
	}

	rootChildren := make(map[string]bool)

	for _, rawDir := range dirs {
		rawDir = strings.TrimSpace(rawDir)
		if rawDir == "" {
			continue
		}
		absRoot, err := filepath.Abs(rawDir)
		if err != nil {
			continue
		}
		realRoot, err := filepath.EvalSymlinks(absRoot)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			continue
		}
		info, err := os.Stat(realRoot)
		if err != nil || !info.IsDir() {
			continue
		}

		_ = filepath.WalkDir(realRoot, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			rel, err := filepath.Rel(realRoot, p)
			if err != nil {
				return nil
			}
			if rel != "." {
				if strings.HasPrefix(d.Name(), ".") {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				depth := strings.Count(rel, string(filepath.Separator)) + 1
				if depth > MaxScanDepth {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
			}

			if d.IsDir() {
				skillMD := filepath.Join(p, "SKILL.md")
				st, err := os.Stat(skillMD)
				if err == nil && !st.IsDir() {
					if err := m.indexSkillDir(realRoot, p, rel); err == nil {
						vPath := filepath.ToSlash(rel)
						if vPath == "." {
							vPath = filepath.Base(realRoot)
						}
						rootChildren[strings.Split(vPath, "/")[0]] = true
					}
					// Do not nest skills inside a skill directory's resources.
					return filepath.SkipDir
				}
			}
			return nil
		})
	}

	// Build virtual root directory entries
	rootList := make([]string, 0, len(rootChildren))
	for name := range rootChildren {
		rootList = append(rootList, name)
	}
	sort.Strings(rootList)
	m.dirsByPath[""] = rootList

	sort.Slice(m.ordered, func(i, j int) bool {
		return m.ordered[i].Name < m.ordered[j].Name
	})
	return m, nil
}

func (m *Manifest) indexSkillDir(realRoot, skillDir, relFromRoot string) error {
	realSkillDir, err := filepath.EvalSymlinks(skillDir)
	if err != nil {
		return err
	}
	if !isWithinDir(realSkillDir, realRoot) {
		return errors.New("skill dir symlink escapes root")
	}

	skillMDPath := filepath.Join(realSkillDir, "SKILL.md")
	data, err := os.ReadFile(skillMDPath)
	if err != nil {
		return err
	}
	fm, _ := ParseFrontmatter(string(data))

	vBase := filepath.ToSlash(relFromRoot)
	if vBase == "." || vBase == "" {
		vBase = filepath.Base(realSkillDir)
	}
	name := strings.TrimSpace(fm.Name)
	if name == "" {
		name = path.Base(vBase)
	}
	// Deduplicate if multiple directories declare same virtual path
	if _, exists := m.skillsByPath[vBase]; exists {
		return nil
	}

	var publishedFiles []string
	dirEntriesMap := make(map[string]map[string]bool)

	_ = filepath.WalkDir(realSkillDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		rel, err := filepath.Rel(realSkillDir, p)
		if err != nil {
			return nil
		}
		if rel == "." {
			return nil
		}
		// Skip hidden files/dirs
		if strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		depth := strings.Count(rel, string(filepath.Separator)) + 1
		if depth > MaxScanDepth {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		// Symlink escape check!
		resolved, err := filepath.EvalSymlinks(p)
		if err != nil || !isWithinDir(resolved, realSkillDir) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		vFull := path.Join(vBase, filepath.ToSlash(rel))
		parentV := path.Dir(vFull)
		if dirEntriesMap[parentV] == nil {
			dirEntriesMap[parentV] = make(map[string]bool)
		}
		if d.IsDir() {
			dirEntriesMap[parentV][d.Name()+"/"] = true
			return nil
		}

		info, err := os.Stat(resolved)
		if err != nil || info.Size() > MaxSkillFileSize {
			return nil
		}
		dirEntriesMap[parentV][d.Name()] = true
		m.filesByPath[vFull] = resolved
		publishedFiles = append(publishedFiles, filepath.ToSlash(rel))
		return nil
	})

	sort.Strings(publishedFiles)
	for dirV, set := range dirEntriesMap {
		list := make([]string, 0, len(set))
		for item := range set {
			list = append(list, item)
		}
		sort.Strings(list)
		m.dirsByPath[dirV] = list
	}

	entry := SkillEntry{
		Name:        name,
		Description: fm.Description,
		Tags:        fm.Tags,
		RelPath:     vBase,
		Files:       publishedFiles,
		RootDir:     realSkillDir,
	}
	m.skillsByName[name] = entry
	m.skillsByPath[vBase] = entry
	m.ordered = append(m.ordered, entry)
	return nil
}

// Summaries returns protocol-ready skill summaries.
func (m *Manifest) Summaries() []protocol.SkillSummary {
	out := make([]protocol.SkillSummary, 0, len(m.ordered))
	for _, s := range m.ordered {
		out = append(out, protocol.SkillSummary{
			Name:        s.Name,
			Description: s.Description,
			Path:        s.RelPath,
			Files:       append([]string(nil), s.Files...),
			Tags:        append([]string(nil), s.Tags...),
		})
	}
	return out
}

// GetByName returns a skill entry by name or relative path.
func (m *Manifest) GetByName(nameOrPath string) (SkillEntry, bool) {
	if s, ok := m.skillsByName[nameOrPath]; ok {
		return s, true
	}
	clean, err := sanitizeVirtualPath(nameOrPath)
	if err == nil {
		if s, ok := m.skillsByPath[clean]; ok {
			return s, true
		}
	}
	return SkillEntry{}, false
}

// ReadFile reads ONLY a published file present in the manifest, strictly rejecting
// path traversal, symlinks outside root, and unpublished file probes.
func (m *Manifest) ReadFile(virtualPath string) (content string, mimeType string, err error) {
	clean, err := sanitizeVirtualPath(virtualPath)
	if err != nil {
		return "", "", err
	}
	// If caller passed just the skill directory path, default to SKILL.md.
	if _, isSkill := m.skillsByPath[clean]; isSkill {
		clean = path.Join(clean, "SKILL.md")
	}
	diskPath, ok := m.filesByPath[clean]
	if !ok {
		return "", "", fmt.Errorf("skill file %q is not published in manifest", virtualPath)
	}
	data, err := os.ReadFile(diskPath)
	if err != nil {
		return "", "", err
	}
	mt := mime.TypeByExtension(filepath.Ext(diskPath))
	if mt == "" {
		if strings.HasSuffix(strings.ToLower(diskPath), ".md") {
			mt = "text/markdown"
		} else {
			mt = "text/plain; charset=utf-8"
		}
	}
	return string(data), mt, nil
}

// ReadDirectory lists ONLY published directory entries recorded in the manifest.
func (m *Manifest) ReadDirectory(virtualPath string) ([]string, error) {
	if strings.TrimSpace(virtualPath) == "" || strings.TrimSpace(virtualPath) == "/" {
		return append([]string(nil), m.dirsByPath[""]...), nil
	}
	clean, err := sanitizeVirtualPath(virtualPath)
	if err != nil {
		return nil, err
	}
	entries, ok := m.dirsByPath[clean]
	if !ok {
		return nil, fmt.Errorf("skill directory %q is not published in manifest", virtualPath)
	}
	return append([]string(nil), entries...), nil
}

// ParseSkillURI parses `skill://<agent>/<path>` into agent slug/AK and relative path.
func ParseSkillURI(rawURI string) (agentRef string, relPath string, err error) {
	if !strings.HasPrefix(rawURI, "skill://") {
		return "", "", fmt.Errorf("invalid skill URI %q: must start with skill://", rawURI)
	}
	rest := strings.TrimPrefix(rawURI, "skill://")
	if strings.ContainsRune(rest, '\x00') || strings.Contains(rest, "\\") {
		return "", "", errors.New("invalid characters in skill URI")
	}
	idx := strings.IndexByte(rest, '/')
	if idx < 0 {
		if rest == "" {
			return "", "", errors.New("missing agent in skill URI")
		}
		return rest, "", nil
	}
	agentRef = rest[:idx]
	rawPath := rest[idx+1:]
	if agentRef == "" {
		return "", "", errors.New("missing agent in skill URI")
	}
	if rawPath == "" {
		return agentRef, "", nil
	}
	clean, err := sanitizeVirtualPath(rawPath)
	if err != nil {
		return "", "", err
	}
	return agentRef, clean, nil
}

func sanitizeVirtualPath(raw string) (string, error) {
	if strings.ContainsRune(raw, '\x00') || strings.Contains(raw, "\\") {
		return "", errors.New("invalid characters in skill path")
	}
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "/")
	if raw == "" {
		return "", errors.New("empty skill path")
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." || seg == "." || strings.HasPrefix(seg, ".") {
			return "", fmt.Errorf("path traversal or hidden segment %q rejected", seg)
		}
	}
	clean := path.Clean(raw)
	if clean == "." || strings.HasPrefix(clean, "..") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("invalid skill path %q", raw)
	}
	return clean, nil
}

func isWithinDir(target, base string) bool {
	target = filepath.Clean(target)
	base = filepath.Clean(base)
	return target == base || strings.HasPrefix(target, base+string(filepath.Separator))
}

// Frontmatter holds parsed YAML frontmatter fields from SKILL.md.
type Frontmatter struct {
	Name        string
	Description string
	Tags        []string
	Extra       map[string]string
}

// ParseFrontmatter parses YAML frontmatter delimited by `---` lines, including
// folded (`>`, `>-`, `>+`) and literal (`|`, `|-`, `|+`) block scalars and lists.
func ParseFrontmatter(markdown string) (Frontmatter, string) {
	fm := Frontmatter{Extra: make(map[string]string)}
	norm := strings.ReplaceAll(markdown, "\r\n", "\n")
	if !strings.HasPrefix(norm, "---\n") {
		return fm, markdown
	}
	lines := strings.Split(norm, "\n")
	endIdx := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			endIdx = i
			break
		}
	}
	if endIdx < 0 {
		return fm, markdown
	}

	fmLines := lines[1:endIdx]
	body := strings.Join(lines[endIdx+1:], "\n")

	for i := 0; i < len(fmLines); i++ {
		line := fmLines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:colon])
		val := strings.TrimSpace(line[colon+1:])

		// Block scalar: > , >- , >+ , | , |- , |+
		if isBlockScalar(val) {
			folded := strings.HasPrefix(val, ">")
			chompStrip := strings.HasSuffix(val, "-")
			var blockLines []string
			baseIndent := -1
			for j := i + 1; j < len(fmLines); j++ {
				next := fmLines[j]
				if strings.TrimSpace(next) == "" {
					blockLines = append(blockLines, "")
					i = j
					continue
				}
				ind := leadingSpaces(next)
				if ind == 0 {
					break
				}
				if baseIndent < 0 || ind < baseIndent {
					baseIndent = ind
				}
				blockLines = append(blockLines, next[minInt(baseIndent, len(next)):])
				i = j
			}
			joined := joinBlockScalar(blockLines, folded, chompStrip)
			assignFM(&fm, key, joined)
			continue
		}

		// Multi-line YAML list
		if val == "" {
			var listItems []string
			for j := i + 1; j < len(fmLines); j++ {
				nextTrim := strings.TrimSpace(fmLines[j])
				if strings.HasPrefix(nextTrim, "- ") {
					listItems = append(listItems, unquoteYAML(strings.TrimSpace(nextTrim[2:])))
					i = j
				} else if nextTrim == "" {
					continue
				} else {
					break
				}
			}
			if key == "tags" {
				fm.Tags = append(fm.Tags, listItems...)
			} else if len(listItems) > 0 {
				fm.Extra[key] = strings.Join(listItems, ",")
			}
			continue
		}

		// Inline list: [a, b, c]
		if strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]") {
			inner := strings.TrimSpace(val[1 : len(val)-1])
			var items []string
			if inner != "" {
				for _, part := range strings.Split(inner, ",") {
					items = append(items, unquoteYAML(strings.TrimSpace(part)))
				}
			}
			if key == "tags" {
				fm.Tags = append(fm.Tags, items...)
			} else {
				fm.Extra[key] = strings.Join(items, ",")
			}
			continue
		}

		assignFM(&fm, key, unquoteYAML(val))
	}

	return fm, body
}

func isBlockScalar(v string) bool {
	return v == ">" || v == ">-" || v == ">+" || v == "|" || v == "|-" || v == "|+"
}

func joinBlockScalar(lines []string, folded, strip bool) string {
	// Trim trailing empty lines when strip or default clip
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if !folded {
		res := strings.Join(lines, "\n")
		if strip {
			return strings.TrimRight(res, "\n")
		}
		return res
	}
	// Folded scalar (>): single newlines become spaces, blank lines become paragraph breaks.
	var sb strings.Builder
	for i, l := range lines {
		if l == "" {
			sb.WriteString("\n")
			continue
		}
		if i > 0 && lines[i-1] != "" {
			sb.WriteByte(' ')
		}
		sb.WriteString(l)
	}
	return strings.TrimSpace(sb.String())
}

func assignFM(fm *Frontmatter, key, val string) {
	switch strings.ToLower(key) {
	case "name":
		fm.Name = val
	case "description":
		fm.Description = val
	default:
		fm.Extra[key] = val
	}
}

func unquoteYAML(s string) string {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func leadingSpaces(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
