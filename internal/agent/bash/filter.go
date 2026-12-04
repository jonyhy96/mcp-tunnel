package bash

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var (
	ansiRegexp     = regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07]*\x07`)
	redirectRegexp = regexp.MustCompile(`(^|[^\\])[<>]|(\|\s*(jq|tee|xargs)\b)`)
)

// OutputFilter optionally compresses noisy command output while preserving structured output.
type OutputFilter interface {
	Filter(command string, output string) string
}

// RegexDenoiserFilter is a built-in output compressor that removes ANSI noise,
// progress carriage returns, and repeated log lines while skipping structured output
// (JSON/XML) or commands containing redirections.
type RegexDenoiserFilter struct {
	MaxRepeatLines int
}

// NewRegexDenoiserFilter returns a default RegexDenoiserFilter.
func NewRegexDenoiserFilter() *RegexDenoiserFilter {
	return &RegexDenoiserFilter{MaxRepeatLines: 3}
}

// Filter compresses noisy text output while preserving structured payloads intact.
func (f *RegexDenoiserFilter) Filter(command string, output string) string {
	if len(output) < 256 {
		return output
	}
	if redirectRegexp.MatchString(command) {
		return output
	}
	trimmed := strings.TrimSpace(output)
	if (strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}")) ||
		(strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]")) {
		if json.Valid([]byte(trimmed)) {
			return output
		}
	}
	if strings.HasPrefix(trimmed, "<?xml") || (strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">")) {
		return output
	}

	cleaned := ansiRegexp.ReplaceAllString(output, "")
	lines := strings.Split(cleaned, "\n")
	maxRep := f.MaxRepeatLines
	if maxRep <= 0 {
		maxRep = 3
	}

	out := make([]string, 0, len(lines))
	var lastLine string
	repeatCount := 0
	flushRepeats := func() {
		if repeatCount > maxRep {
			out = append(out, fmt.Sprintf("... [repeated %d more times]", repeatCount-maxRep))
		}
	}

	for _, line := range lines {
		if idx := strings.LastIndexByte(line, '\r'); idx >= 0 {
			line = line[idx+1:]
		}
		if line == lastLine && strings.TrimSpace(line) != "" {
			repeatCount++
			if repeatCount <= maxRep {
				out = append(out, line)
			}
			continue
		}
		flushRepeats()
		lastLine = line
		repeatCount = 1
		out = append(out, line)
	}
	flushRepeats()
	return strings.Join(out, "\n")
}

// ExternalCommandFilter delegates output compression to an external binary (such as `rtk`),
// safely falling back to the original output on error or when structured output is detected.
type ExternalCommandFilter struct {
	Binary  string
	Args    []string
	Timeout time.Duration
}

// Filter pipes output through the external compressor if safe to do so.
func (f *ExternalCommandFilter) Filter(command string, output string) string {
	if f.Binary == "" || len(output) < 256 || redirectRegexp.MatchString(command) {
		return output
	}
	trimmed := strings.TrimSpace(output)
	if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid([]byte(trimmed)) {
		return output
	}
	timeout := f.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, f.Binary, f.Args...)
	cmd.Stdin = strings.NewReader(output)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	if err := cmd.Run(); err != nil || buf.Len() == 0 {
		return output
	}
	return buf.String()
}
