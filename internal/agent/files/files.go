package files

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/mcp-tunnel/mcp-tunnel/pkg/policy"
	"github.com/mcp-tunnel/mcp-tunnel/pkg/protocol"
)

// Scope carries policy path boundaries passed by Gateway per call.
type Scope struct {
	WorkDir      string
	AllowedPaths []string
	BlockedPaths []string
}

// ResolveScopedPath cleans, resolves, and validates rawPath against Scope.
func ResolveScopedPath(rawPath string, scope Scope) (string, error) {
	if strings.TrimSpace(rawPath) == "" {
		if scope.WorkDir != "" {
			rawPath = scope.WorkDir
		} else {
			return "", errors.New("path is required")
		}
	}
	p := rawPath
	if !filepath.IsAbs(p) && scope.WorkDir != "" {
		p = filepath.Join(scope.WorkDir, p)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if err := policy.ValidatePathScope(abs, scope.WorkDir, scope.AllowedPaths, scope.BlockedPaths); err != nil {
		return "", err
	}
	return abs, nil
}

// Entry describes a file or directory returned by List.
type Entry struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	IsDir bool   `json:"is_dir"`
	Size  int64  `json:"size"`
	Mode  string `json:"mode"`
}

// List lists directory contents with optional recursion and depth/entry caps.
func List(args map[string]any, scope Scope) (map[string]any, error) {
	rawPath, _ := args["path"].(string)
	if rawPath == "" {
		if scope.WorkDir != "" {
			rawPath = scope.WorkDir
		} else {
			rawPath = "."
		}
	}
	root, err := ResolveScopedPath(rawPath, scope)
	if err != nil {
		return nil, err
	}
	recursive, _ := args["recursive"].(bool)
	includeHidden, _ := args["include_hidden"].(bool)
	maxDepth := IntArg(args, "max_depth", 3)
	maxEntries := IntArg(args, "max_entries", 500)
	if maxEntries <= 0 {
		maxEntries = 500
	}

	entries := make([]Entry, 0, 32)
	truncated := false

	if !recursive {
		dirEntries, err := os.ReadDir(root)
		if err != nil {
			return nil, err
		}
		for _, de := range dirEntries {
			if !includeHidden && strings.HasPrefix(de.Name(), ".") {
				continue
			}
			full := filepath.Join(root, de.Name())
			if err := policy.ValidatePathScope(full, scope.WorkDir, scope.AllowedPaths, scope.BlockedPaths); err != nil {
				continue
			}
			info, err := de.Info()
			if err != nil {
				continue
			}
			entries = append(entries, Entry{
				Name:  de.Name(),
				Path:  full,
				IsDir: de.IsDir(),
				Size:  info.Size(),
				Mode:  info.Mode().String(),
			})
			if len(entries) >= maxEntries {
				truncated = true
				break
			}
		}
	} else {
		stopErr := errors.New("max entries reached")
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || p == root {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			depth := strings.Count(rel, string(filepath.Separator)) + 1
			if !includeHidden && strings.HasPrefix(d.Name(), ".") {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if err := policy.ValidatePathScope(p, scope.WorkDir, scope.AllowedPaths, scope.BlockedPaths); err != nil {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if maxDepth > 0 && depth > maxDepth {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			entries = append(entries, Entry{
				Name:  rel,
				Path:  p,
				IsDir: d.IsDir(),
				Size:  info.Size(),
				Mode:  info.Mode().String(),
			})
			if len(entries) >= maxEntries {
				truncated = true
				return stopErr
			}
			return nil
		})
		if err != nil && !errors.Is(err, stopErr) {
			return nil, err
		}
	}

	return map[string]any{
		"root":      root,
		"entries":   entries,
		"count":     len(entries),
		"truncated": truncated,
	}, nil
}

// Read supports numbered line ranges (start_line/end_line) OR byte chunks (offset/length) with optional base64.
func Read(args map[string]any, scope Scope) (map[string]any, error) {
	rawPath, _ := args["path"].(string)
	fullPath, err := ResolveScopedPath(rawPath, scope)
	if err != nil {
		return nil, err
	}

	f, err := os.Open(fullPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%q is a directory; use list_files", fullPath)
	}

	_, hasOffset := args["offset"]
	_, hasLength := args["length"]
	useBase64, _ := args["base64"].(bool)

	if hasOffset || hasLength || useBase64 {
		offset := int64(IntArg(args, "offset", 0))
		if offset < 0 {
			offset = 0
		}
		length := int64(IntArg(args, "length", 64*1024))
		if length <= 0 || length > 4*1024*1024 {
			length = 64 * 1024
		}
		if offset > info.Size() {
			offset = info.Size()
		}
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return nil, err
		}
		buf := make([]byte, length)
		n, err := io.ReadFull(f, buf)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, err
		}
		buf = buf[:n]
		content := string(buf)
		if useBase64 {
			content = base64.StdEncoding.EncodeToString(buf)
		}
		return map[string]any{
			"path":        fullPath,
			"size":        info.Size(),
			"offset":      offset,
			"bytes_read":  n,
			"next_offset": offset + int64(n),
			"eof":         offset+int64(n) >= info.Size(),
			"base64":      useBase64,
			"content":     content,
		}, nil
	}

	startLine := IntArg(args, "start_line", 1)
	if startLine < 1 {
		startLine = 1
	}
	endLine := IntArg(args, "end_line", startLine+400-1)
	if endLine < startLine {
		endLine = startLine
	}

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	var sb strings.Builder
	lineNum := 0
	linesReturned := 0
	for scanner.Scan() {
		lineNum++
		if lineNum < startLine || lineNum > endLine {
			continue
		}
		fmt.Fprintf(&sb, "%d: %s\n", lineNum, scanner.Text())
		linesReturned++
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return map[string]any{
		"path":           fullPath,
		"size":           info.Size(),
		"start_line":     startLine,
		"end_line":       startLine + linesReturned - 1,
		"total_lines":    lineNum,
		"lines_returned": linesReturned,
		"content":        sb.String(),
	}, nil
}

// Write writes content atomically (preserving existing file mode) or appends for chunked uploads.
func Write(args map[string]any, scope Scope) (map[string]any, error) {
	rawPath, _ := args["path"].(string)
	fullPath, err := ResolveScopedPath(rawPath, scope)
	if err != nil {
		return nil, err
	}
	contentStr, ok := args["content"].(string)
	if !ok {
		return nil, errors.New("content is required")
	}
	isBase64, _ := args["base64"].(bool)
	appendMode, _ := args["append"].(bool)
	createDirs, hasCreateDirs := args["create_dirs"].(bool)
	if !hasCreateDirs {
		createDirs = true
	}

	var data []byte
	if isBase64 {
		data, err = base64.StdEncoding.DecodeString(contentStr)
		if err != nil {
			return nil, fmt.Errorf("invalid base64 content: %w", err)
		}
	} else {
		data = []byte(contentStr)
	}

	if createDirs {
		if err := os.MkdirAll(filepath.Dir(fullPath), 0755); err != nil {
			return nil, err
		}
	}

	if appendMode {
		f, err := os.OpenFile(fullPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			return nil, err
		}
		n, werr := f.Write(data)
		cerr := f.Close()
		if werr != nil {
			return nil, werr
		}
		if cerr != nil {
			return nil, cerr
		}
		info, _ := os.Stat(fullPath)
		var total int64
		if info != nil {
			total = info.Size()
		}
		return map[string]any{
			"path":          fullPath,
			"bytes_written": n,
			"total_size":    total,
			"append":        true,
		}, nil
	}

	mode := os.FileMode(0644)
	if st, err := os.Stat(fullPath); err == nil {
		mode = st.Mode().Perm()
	}
	if modeStr, ok := args["mode"].(string); ok && modeStr != "" {
		if parsed, err := strconv.ParseUint(modeStr, 8, 32); err == nil {
			mode = os.FileMode(parsed)
		}
	}

	if err := AtomicWriteFile(fullPath, data, mode); err != nil {
		return nil, err
	}
	return map[string]any{
		"path":          fullPath,
		"bytes_written": len(data),
		"mode":          fmt.Sprintf("%04o", mode),
		"atomic":        true,
	}, nil
}

// StrReplace performs exact string replacement in a file while preserving file permissions.
func StrReplace(args map[string]any, scope Scope) (map[string]any, error) {
	rawPath, _ := args["path"].(string)
	fullPath, err := ResolveScopedPath(rawPath, scope)
	if err != nil {
		return nil, err
	}
	oldStr, ok := args["old_str"].(string)
	if !ok || oldStr == "" {
		return nil, errors.New("old_str must be a non-empty string")
	}
	newStr, ok := args["new_str"].(string)
	if !ok {
		return nil, errors.New("new_str is required")
	}
	replaceAll, _ := args["replace_all"].(bool)

	st, err := os.Stat(fullPath)
	if err != nil {
		return nil, err
	}
	mode := st.Mode().Perm()

	origBytes, err := os.ReadFile(fullPath)
	if err != nil {
		return nil, err
	}
	orig := string(origBytes)
	count := strings.Count(orig, oldStr)
	if count == 0 {
		return nil, errors.New("old_str not found in file")
	}
	if count > 1 && !replaceAll {
		return nil, fmt.Errorf("old_str matched %d times; specify more context or set replace_all=true", count)
	}

	var updated string
	if replaceAll {
		updated = strings.ReplaceAll(orig, oldStr, newStr)
	} else {
		updated = strings.Replace(orig, oldStr, newStr, 1)
		count = 1
	}

	if err := AtomicWriteFile(fullPath, []byte(updated), mode); err != nil {
		return nil, err
	}

	return map[string]any{
		"path":         fullPath,
		"replacements": count,
		"mode":         fmt.Sprintf("%04o", mode),
	}, nil
}

// AtomicWriteFile writes data to a temporary sibling file, fsyncs, chmods, and renames into dst.
func AtomicWriteFile(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	tmp := filepath.Join(dir, "."+filepath.Base(dst)+".tmp."+protocol.RandomHex(6))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Chmod(tmp, mode)
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// IntArg extracts an integer argument from JSON-decoded maps with default fallback.
func IntArg(args map[string]any, key string, def int) int {
	v, ok := args[key]
	if !ok || v == nil {
		return def
	}
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case string:
		if parsed, err := strconv.Atoi(n); err == nil {
			return parsed
		}
	}
	return def
}
