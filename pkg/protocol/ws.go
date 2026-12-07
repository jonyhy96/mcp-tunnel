package protocol

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	OpContinuation byte = 0x0
	OpText         byte = 0x1
	OpBinary       byte = 0x2
	OpClose        byte = 0x8
	OpPing         byte = 0x9
	OpPong         byte = 0xA

	DefaultMaxMessageBytes = 32 * 1024 * 1024 // 32 MiB
)

var (
	ErrClosed          = errors.New("websocket connection closed")
	ErrMessageTooLarge = errors.New("websocket message exceeds maximum allowed size")
)

// WSConn is a concurrency-safe RFC 6455 WebSocket connection implemented using
// only the Go standard library.
type WSConn struct {
	conn     net.Conn
	br       *bufio.Reader
	isClient bool
	maxBytes int64

	readMu       sync.Mutex
	writeMu      sync.Mutex
	writeTimeout time.Duration

	closedMu sync.Mutex
	closed   bool

	cbMu   sync.RWMutex
	onPing func(payload []byte)
	onPong func(payload []byte)
}

// NewWSConn wraps an already-upgraded net.Conn.
func NewWSConn(conn net.Conn, br *bufio.Reader, isClient bool) *WSConn {
	if br == nil {
		br = bufio.NewReaderSize(conn, 16*1024)
	}
	return &WSConn{
		conn:     conn,
		br:       br,
		isClient: isClient,
		maxBytes: DefaultMaxMessageBytes,
	}
}

// SetMaxMessageBytes configures the maximum accepted reassembled message size.
func (c *WSConn) SetMaxMessageBytes(n int64) {
	if n > 0 {
		c.maxBytes = n
	}
}

// SetOnPing registers a callback invoked whenever a Ping control frame arrives.
func (c *WSConn) SetOnPing(fn func(payload []byte)) {
	c.cbMu.Lock()
	c.onPing = fn
	c.cbMu.Unlock()
}

// SetOnPong registers a callback invoked whenever a Pong control frame arrives.
func (c *WSConn) SetOnPong(fn func(payload []byte)) {
	c.cbMu.Lock()
	c.onPong = fn
	c.cbMu.Unlock()
}

// SetWriteTimeout configures a per-frame write deadline applied automatically on
// every outgoing WebSocket frame (including Ping, Pong, and JSON frames).
// Passing d <= 0 disables automatic write deadlines.
func (c *WSConn) SetWriteTimeout(d time.Duration) {
	c.writeMu.Lock()
	c.writeTimeout = d
	c.writeMu.Unlock()
}

// SetReadDeadline sets the read deadline on the underlying connection.
func (c *WSConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

// SetWriteDeadline sets the write deadline on the underlying connection.
func (c *WSConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

// RemoteAddr returns the remote network address.
func (c *WSConn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

// Close sends a best-effort WebSocket close frame and closes the underlying TCP connection.
func (c *WSConn) Close() error {
	c.closedMu.Lock()
	if c.closed {
		c.closedMu.Unlock()
		return nil
	}
	c.closed = true
	c.closedMu.Unlock()

	if c.writeMu.TryLock() {
		closeTimeout := 2 * time.Second
		if c.writeTimeout > 0 && c.writeTimeout < closeTimeout {
			closeTimeout = c.writeTimeout
		}
		_ = c.conn.SetWriteDeadline(time.Now().Add(closeTimeout))
		_ = c.writeFrameLocked(OpClose, []byte{0x03, 0xe8}) // 1000 Normal Closure
		c.writeMu.Unlock()
	}
	return c.conn.Close()
}

// Ping sends a WebSocket Ping control frame.
func (c *WSConn) Ping(payload []byte) error {
	if len(payload) > 125 {
		payload = payload[:125]
	}
	return c.writeFrame(OpPing, payload)
}

// WriteMessage writes a single unfragmented text or binary message.
func (c *WSConn) WriteMessage(opcode byte, data []byte) error {
	return c.writeFrame(opcode, data)
}

// WriteJSON marshals v as JSON and writes it as a text frame.
func (c *WSConn) WriteJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.writeFrame(OpText, b)
}

// ReadJSON reads the next text/binary message and unmarshals it into v.
func (c *WSConn) ReadJSON(v any) error {
	_, data, err := c.ReadMessage()
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// ReadMessage reads a complete WebSocket data message, transparently handling
// fragmentation and Ping/Pong/Close control frames.
func (c *WSConn) ReadMessage() (byte, []byte, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	var msgOp byte
	var buf []byte

	for {
		fin, op, payload, err := c.readFrame()
		if err != nil {
			return 0, nil, err
		}

		switch op {
		case OpPing:
			c.cbMu.RLock()
			fn := c.onPing
			c.cbMu.RUnlock()
			if fn != nil {
				fn(payload)
			}
			_ = c.writeFrame(OpPong, payload)
			continue
		case OpPong:
			c.cbMu.RLock()
			fn := c.onPong
			c.cbMu.RUnlock()
			if fn != nil {
				fn(payload)
			}
			continue
		case OpClose:
			_ = c.Close()
			return 0, nil, ErrClosed
		case OpText, OpBinary:
			if msgOp != 0 {
				return 0, nil, errors.New("websocket protocol error: unexpected data frame mid-fragment")
			}
			msgOp = op
			buf = append(buf, payload...)
		case OpContinuation:
			if msgOp == 0 {
				return 0, nil, errors.New("websocket protocol error: unexpected continuation frame")
			}
			buf = append(buf, payload...)
		default:
			return 0, nil, fmt.Errorf("websocket protocol error: unsupported opcode 0x%x", op)
		}

		if int64(len(buf)) > c.maxBytes {
			return 0, nil, ErrMessageTooLarge
		}
		if fin {
			return msgOp, buf, nil
		}
	}
}

func (c *WSConn) readFrame() (fin bool, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(c.br, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	fin = (hdr[0] & 0x80) != 0
	opcode = hdr[0] & 0x0F
	masked := (hdr[1] & 0x80) != 0
	plen := int64(hdr[1] & 0x7F)

	// RFC 6455: server MUST require client frames to be masked; client receives unmasked frames.
	if !c.isClient && !masked {
		return false, 0, nil, errors.New("websocket protocol error: client frame must be masked")
	}

	switch plen {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		plen = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		u := binary.BigEndian.Uint64(ext[:])
		if u > uint64(c.maxBytes) {
			return false, 0, nil, ErrMessageTooLarge
		}
		plen = int64(u)
	}

	if plen > c.maxBytes {
		return false, 0, nil, ErrMessageTooLarge
	}

	var maskKey [4]byte
	if masked {
		if _, err = io.ReadFull(c.br, maskKey[:]); err != nil {
			return false, 0, nil, err
		}
	}

	if plen > 0 {
		payload = make([]byte, plen)
		if _, err = io.ReadFull(c.br, payload); err != nil {
			return false, 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
	}

	return fin, opcode, payload, nil
}

func (c *WSConn) writeFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.writeTimeout > 0 {
		_ = c.conn.SetWriteDeadline(time.Now().Add(c.writeTimeout))
	}
	return c.writeFrameLocked(opcode, payload)
}

func (c *WSConn) writeFrameLocked(opcode byte, payload []byte) error {
	header := make([]byte, 0, 14)
	header = append(header, 0x80|opcode) // FIN=1

	var maskBit byte
	if c.isClient {
		maskBit = 0x80
	}

	n := len(payload)
	switch {
	case n < 126:
		header = append(header, maskBit|byte(n))
	case n <= 65535:
		header = append(header, maskBit|126, byte(n>>8), byte(n))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		header = append(header, maskBit|127)
		header = append(header, ext[:]...)
	}

	var out []byte
	if c.isClient {
		var maskKey [4]byte
		if _, err := io.ReadFull(rand.Reader, maskKey[:]); err != nil {
			return err
		}
		header = append(header, maskKey[:]...)
		out = make([]byte, len(header)+n)
		copy(out, header)
		body := out[len(header):]
		for i := 0; i < n; i++ {
			body[i] = payload[i] ^ maskKey[i%4]
		}
	} else {
		out = make([]byte, len(header)+n)
		copy(out, header)
		copy(out[len(header):], payload)
	}

	_, err := c.conn.Write(out)
	return err
}

func computeAcceptKey(key string) string {
	h := sha1.New()
	_, _ = h.Write([]byte(strings.TrimSpace(key) + wsGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerContainsToken(h http.Header, key, token string) bool {
	for _, v := range h.Values(key) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

// Upgrade upgrades an incoming HTTP/1.1 request to a WebSocket connection.
func Upgrade(w http.ResponseWriter, r *http.Request) (*WSConn, error) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil, errors.New("websocket upgrade requires GET")
	}
	if !headerContainsToken(r.Header, "Connection", "upgrade") ||
		!strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		http.Error(w, "bad websocket upgrade headers", http.StatusBadRequest)
		return nil, errors.New("missing websocket upgrade headers")
	}
	if strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" {
		w.Header().Set("Sec-WebSocket-Version", "13")
		http.Error(w, "unsupported websocket version", http.StatusUpgradeRequired)
		return nil, errors.New("unsupported websocket version")
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, errors.New("missing Sec-WebSocket-Key")
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "websocket hijack unsupported", http.StatusInternalServerError)
		return nil, errors.New("http.ResponseWriter does not implement http.Hijacker")
	}

	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}

	accept := computeAcceptKey(key)
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"

	if _, err := rw.WriteString(resp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}

	return NewWSConn(conn, rw.Reader, false), nil
}

// DialOptions customizes outbound WebSocket dialing.
type DialOptions struct {
	Headers   http.Header
	TLSConfig *tls.Config
	Timeout   time.Duration
}

// Dial establishes an outbound WebSocket connection to ws:// or wss:// URL.
func Dial(ctx context.Context, rawURL string, opts *DialOptions) (*WSConn, error) {
	if opts == nil {
		opts = &DialOptions{}
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse ws url: %w", err)
	}
	var isTLS bool
	switch strings.ToLower(u.Scheme) {
	case "ws", "http":
		isTLS = false
	case "wss", "https":
		isTLS = true
	default:
		return nil, fmt.Errorf("unsupported websocket scheme %q", u.Scheme)
	}

	host := u.Host
	if !strings.Contains(host, ":") {
		if isTLS {
			host += ":443"
		} else {
			host += ":80"
		}
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}

	var conn net.Conn
	if isTLS {
		tlsCfg := opts.TLSConfig
		if tlsCfg == nil {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		} else {
			tlsCfg = tlsCfg.Clone()
		}
		if tlsCfg.ServerName == "" {
			h, _, splitErr := net.SplitHostPort(host)
			if splitErr == nil {
				tlsCfg.ServerName = h
			}
		}
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsCfg}
		conn, err = tlsDialer.DialContext(ctx, "tcp", host)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", host)
	}
	if err != nil {
		return nil, err
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	var keyBytes [16]byte
	if _, err := io.ReadFull(rand.Reader, keyBytes[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	secKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	reqPath := u.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}

	var sb strings.Builder
	sb.WriteString("GET " + reqPath + " HTTP/1.1\r\n")
	sb.WriteString("Host: " + u.Host + "\r\n")
	sb.WriteString("Upgrade: websocket\r\n")
	sb.WriteString("Connection: Upgrade\r\n")
	sb.WriteString("Sec-WebSocket-Key: " + secKey + "\r\n")
	sb.WriteString("Sec-WebSocket-Version: 13\r\n")
	for k, vals := range opts.Headers {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Upgrade") ||
			strings.EqualFold(k, "Connection") || strings.EqualFold(k, "Sec-WebSocket-Key") ||
			strings.EqualFold(k, "Sec-WebSocket-Version") {
			continue
		}
		for _, v := range vals {
			sb.WriteString(k + ": " + v + "\r\n")
		}
	}
	sb.WriteString("\r\n")

	if _, err := io.WriteString(conn, sb.String()); err != nil {
		_ = conn.Close()
		return nil, err
	}

	br := bufio.NewReaderSize(conn, 16*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read ws upgrade response: %w", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, fmt.Errorf("websocket upgrade rejected: HTTP %d %s", resp.StatusCode, resp.Status)
	}
	expectedAccept := computeAcceptKey(secKey)
	if strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")) != expectedAccept {
		_ = conn.Close()
		return nil, errors.New("websocket upgrade failed: invalid Sec-WebSocket-Accept")
	}

	// Clear handshake deadline once connected.
	_ = conn.SetDeadline(time.Time{})
	return NewWSConn(conn, br, true), nil
}
