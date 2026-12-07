package protocol

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWebSocketRoundTripAndConcurrency(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Test-Header") != "ok" {
			http.Error(w, "missing custom header", http.StatusBadRequest)
			return
		}
		conn, err := Upgrade(w, r)
		if err != nil {
			t.Errorf("upgrade failed: %v", err)
			return
		}
		defer conn.Close()

		for {
			op, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if err := conn.WriteMessage(op, data); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	hdr := http.Header{}
	hdr.Set("X-Test-Header", "ok")
	client, err := Dial(context.Background(), wsURL, &DialOptions{Headers: hdr, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer client.Close()

	// Ping/Pong check
	pongCh := make(chan []byte, 1)
	client.SetOnPong(func(payload []byte) {
		pongCh <- append([]byte(nil), payload...)
	})
	if err := client.Ping([]byte("hello-ping")); err != nil {
		t.Fatalf("ping failed: %v", err)
	}

	// Large payload (>65535 bytes to exercise 64-bit length encoding)
	large := bytes.Repeat([]byte("A"), 100_000)
	if err := client.WriteMessage(OpBinary, large); err != nil {
		t.Fatalf("write large failed: %v", err)
	}
	op, got, err := client.ReadMessage()
	if err != nil {
		t.Fatalf("read large failed: %v", err)
	}
	if op != OpBinary || !bytes.Equal(got, large) {
		t.Fatalf("large echo mismatch: op=%d len=%d", op, len(got))
	}

	select {
	case p := <-pongCh:
		if string(p) != "hello-ping" {
			t.Fatalf("unexpected pong payload: %q", string(p))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for pong")
	}

	// Concurrent writes under -race
	const N = 20
	var wg sync.WaitGroup
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			f, err := NewFrame(FrameHeartbeat, RandomHex(8), HeartbeatPayload{ActiveJobs: idx})
			if err != nil {
				t.Errorf("new frame: %v", err)
				return
			}
			if err := client.WriteJSON(f); err != nil {
				t.Errorf("write json: %v", err)
			}
		}(i)
	}
	wg.Wait()

	for i := 0; i < N; i++ {
		var f Frame
		if err := client.ReadJSON(&f); err != nil {
			t.Fatalf("read json %d failed: %v", i, err)
		}
		if f.Type != FrameHeartbeat {
			t.Fatalf("unexpected frame type %q", f.Type)
		}
	}
}

func TestRedactAndTraceContext(t *testing.T) {
	if got := RedactSecret("short"); got != "****" {
		t.Fatalf("expected ****, got %q", got)
	}
	if got := RedactSecret("1234567890abcdef"); got != "1234****cdef" {
		t.Fatalf("unexpected redacted secret: %q", got)
	}
	if got := RedactHeaderValue("Bearer supersecrettoken1234"); got != "Bearer supe****1234" {
		t.Fatalf("unexpected redacted header: %q", got)
	}

	tc := NewTraceContext()
	parsed, ok := ParseTraceParent(tc.String())
	if !ok || parsed.TraceID != tc.TraceID || parsed.ParentID != tc.ParentID {
		t.Fatalf("traceparent roundtrip failed: %q -> %+v (%v)", tc.String(), parsed, ok)
	}
	child := parsed.Child()
	if child.TraceID != tc.TraceID || child.ParentID == tc.ParentID {
		t.Fatalf("invalid child trace: %+v", child)
	}
	if _, ok := ParseTraceParent("00-00000000000000000000000000000000-1234567890abcdef-01"); ok {
		t.Fatal("zero trace ID should be rejected")
	}
}

func TestWSConnWriteTimeoutAndPingCallback(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	ws := NewWSConn(c1, nil, true)
	ws.SetWriteTimeout(80 * time.Millisecond)

	start := time.Now()
	err := ws.Ping([]byte("blocked"))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected write timeout error on unreading pipe")
	}
	if elapsed > time.Second {
		t.Fatalf("write timeout took too long: %s", elapsed)
	}

	// Verify SetOnPing fires when peer sends a Ping frame.
	sConn, clConn := net.Pipe()
	defer sConn.Close()
	defer clConn.Close()

	serverWS := NewWSConn(sConn, nil, false)
	clientWS := NewWSConn(clConn, nil, true)

	pingCh := make(chan string, 1)
	serverWS.SetOnPing(func(p []byte) {
		pingCh <- string(p)
	})
	pongCh := make(chan string, 1)
	clientWS.SetOnPong(func(p []byte) {
		pongCh <- string(p)
	})

	go func() {
		_, _, _ = serverWS.ReadMessage()
	}()
	go func() {
		_, _, _ = clientWS.ReadMessage()
	}()

	if err := clientWS.Ping([]byte("hb-ping")); err != nil {
		t.Fatalf("client ping failed: %v", err)
	}
	select {
	case got := <-pingCh:
		if got != "hb-ping" {
			t.Fatalf("unexpected ping payload %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for server SetOnPing")
	}
	select {
	case got := <-pongCh:
		if got != "hb-ping" {
			t.Fatalf("unexpected pong payload %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for client SetOnPong")
	}
}
