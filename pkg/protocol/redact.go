package protocol

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// RandomHex generates nBytes of cryptographically random data encoded as lowercase hex.
func RandomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	return hex.EncodeToString(b)
}

// HashSecret returns the lowercase hex SHA-256 digest of a secret value.
func HashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// RedactSecret masks sensitive tokens, AKs, HUB_KEYs, and install codes for safe logging.
func RedactSecret(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "****" + s[len(s)-4:]
}

// RedactHeaderValue redacts Authorization or secret HTTP headers.
func RedactHeaderValue(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if parts := strings.SplitN(v, " ", 2); len(parts) == 2 {
		return parts[0] + " " + RedactSecret(parts[1])
	}
	return RedactSecret(v)
}

// TraceContext models W3C Trace Context (traceparent / tracestate) per SEP-414.
type TraceContext struct {
	Version    string
	TraceID    string
	ParentID   string
	TraceFlags string
	TraceState string
}

// NewTraceContext creates a fresh sampled W3C TraceContext.
func NewTraceContext() TraceContext {
	return TraceContext{
		Version:    "00",
		TraceID:    RandomHex(16),
		ParentID:   RandomHex(8),
		TraceFlags: "01",
	}
}

// ParseTraceParent validates and parses a W3C traceparent header value.
func ParseTraceParent(raw string) (TraceContext, bool) {
	raw = strings.TrimSpace(raw)
	parts := strings.Split(raw, "-")
	if len(parts) != 4 {
		return TraceContext{}, false
	}
	ver, tid, pid, flags := parts[0], parts[1], parts[2], parts[3]
	if len(ver) != 2 || len(tid) != 32 || len(pid) != 16 || len(flags) != 2 {
		return TraceContext{}, false
	}
	if ver == "ff" || !isLowerHex(ver) || !isLowerHex(tid) || !isLowerHex(pid) || !isLowerHex(flags) {
		return TraceContext{}, false
	}
	if tid == strings.Repeat("0", 32) || pid == strings.Repeat("0", 16) {
		return TraceContext{}, false
	}
	return TraceContext{
		Version:    ver,
		TraceID:    tid,
		ParentID:   pid,
		TraceFlags: flags,
	}, true
}

// String formats TraceContext as a valid W3C traceparent header.
func (t TraceContext) String() string {
	if t.Version == "" || t.TraceID == "" || t.ParentID == "" || t.TraceFlags == "" {
		return ""
	}
	return t.Version + "-" + t.TraceID + "-" + t.ParentID + "-" + t.TraceFlags
}

// Child returns a new child span inheriting the TraceID and TraceFlags.
func (t TraceContext) Child() TraceContext {
	if t.TraceID == "" {
		return NewTraceContext()
	}
	return TraceContext{
		Version:    "00",
		TraceID:    t.TraceID,
		ParentID:   RandomHex(8),
		TraceFlags: t.TraceFlags,
		TraceState: t.TraceState,
	}
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
