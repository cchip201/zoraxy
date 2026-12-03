package plugins

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Backlog 2489.32: the response guard (sniff_guard.go) in isolation. The
// connection-level behaviour is in sniff_keepalive_test.go; here the pieces:
// when "Connection: close" is added, what the end of a request does with a
// client that stopped sending, and which interfaces the wrapper keeps.

// stallBody is a client body that delivers its first bytes and then blocks, as
// a connection read does, until a read deadline fires (the recorder below) or
// the body is closed (a stream's body).
type stallBody struct {
	first   []byte
	wake    chan struct{}
	once    sync.Once
	reads   atomic.Int32
	closes  atomic.Int32
	onClose bool // Close wakes the read (a stream's body); a connection body ignores it
	sent    bool
}

func newStallBody(first string, closeWakes bool) *stallBody {
	return &stallBody{first: []byte(first), wake: make(chan struct{}), onClose: closeWakes}
}

func (s *stallBody) Read(p []byte) (int, error) {
	s.reads.Add(1)
	if !s.sent {
		s.sent = true
		return copy(p, s.first), nil
	}
	<-s.wake
	return 0, os.ErrDeadlineExceeded
}

func (s *stallBody) Close() error {
	s.closes.Add(1)
	if s.onClose {
		s.expire()
	}
	return nil
}

func (s *stallBody) expire() { s.once.Do(func() { close(s.wake) }) }

// connRecorder is a response recorder with a connection's read deadline: a
// deadline wakes the client body that is blocked in a read.
type connRecorder struct {
	*httptest.ResponseRecorder
	body *stallBody
	mu   sync.Mutex
	set  []time.Time
}

func (c *connRecorder) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.set = append(c.set, t)
	c.mu.Unlock()
	time.AfterFunc(time.Until(t), c.body.expire)
	return nil
}

func (c *connRecorder) deadlines() []time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Time(nil), c.set...)
}

// guardedPOST builds a guarded request over a stalling body and runs the sniff
// (the plugin skips), as the router does; the caller answers and releases.
func guardedPOST(t *testing.T, body *stallBody, rec http.ResponseWriter, proto int) (*Plugin, http.ResponseWriter, *http.Request, func()) {
	t.Helper()
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotImplemented) })
	t.Cleanup(stop)
	p.Spec.DynamicCaptureSniffBodyKB = 64
	req := httptest.NewRequest("POST", "http://example.com/upload", nil)
	req.Body, req.ContentLength = body, 5000
	req.ProtoMajor = proto
	gw, done := guardFront(p, rec, req)
	if handled, _ := p.HandleDynamicRoute(gw, req, "203.0.113.5"); handled {
		t.Fatal("the plugin skipped: the request must not be handled")
	}
	return p, gw, req, done
}

// A response written while the client's body is not read to its end closes the
// connection (HTTP/1.x); a stream (HTTP/2) has no connection header at all.
func TestUnreadBodyClosesTheConnectionWithTheResponse(t *testing.T) {
	setVar(t, &sniffBodyWait, 50*time.Millisecond)
	setVar(t, &sniffExitGrace, 50*time.Millisecond)

	for _, tc := range []struct {
		name      string
		proto     int
		write     func(w http.ResponseWriter)
		wantClose bool
	}{
		{"h1 WriteHeader", 1, func(w http.ResponseWriter) { w.WriteHeader(401) }, true},
		{"h1 first Write", 1, func(w http.ResponseWriter) { w.Write([]byte("no")) }, true},
		{"h1 first WriteString", 1, func(w http.ResponseWriter) { io.WriteString(w, "no") }, true},
		{"h1 Flush", 1, func(w http.ResponseWriter) { w.(http.Flusher).Flush() }, true},
		{"h2", 2, func(w http.ResponseWriter) { w.WriteHeader(401) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := newStallBody("user=a", true)
			rec := &connRecorder{ResponseRecorder: httptest.NewRecorder(), body: body}
			_, gw, _, done := guardedPOST(t, body, rec, tc.proto)
			defer done()
			tc.write(gw)
			if got := rec.Header().Get("Connection") == "close"; got != tc.wantClose {
				t.Fatalf("Connection: close = %v, want %v (header %q)", got, tc.wantClose, rec.Header().Get("Connection"))
			}
		})
	}
}

// An informational header is not the response: the connection header goes with the final one.
func TestInformationalHeaderIsNotTheResponse(t *testing.T) {
	setVar(t, &sniffBodyWait, 50*time.Millisecond)
	setVar(t, &sniffExitGrace, 50*time.Millisecond)
	g := &routeGuard{r: httptest.NewRequest("POST", "http://example.com/", nil), rw: httptest.NewRecorder()}
	g.tee = newBodyTee(newStallBody("a", true), 10)
	defer g.tee.src.Close()
	g.beforeHeader(103)
	if g.wroteHeader || g.rw.Header().Get("Connection") != "" {
		t.Fatalf("a 103 counted as the response (wroteHeader %v, Connection %q)", g.wroteHeader, g.rw.Header().Get("Connection"))
	}
	g.beforeHeader(http.StatusSwitchingProtocols)
	if !g.wroteHeader || g.rw.Header().Get("Connection") != "" {
		t.Fatalf("a 101 must be the response and must not get Connection: close (wroteHeader %v, Connection %q)", g.wroteHeader, g.rw.Header().Get("Connection"))
	}
}

// A body that was read to EOF leaves the connection alone and costs no deadline.
func TestBodyReadToTheEndKeepsTheConnectionAndSetsNoDeadline(t *testing.T) {
	setVar(t, &sniffBodyWait, 2*time.Second)
	rec := &connRecorder{ResponseRecorder: httptest.NewRecorder(), body: newStallBody("", false)}
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotImplemented) })
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 64
	req := httptest.NewRequest("POST", "http://example.com/upload", strings.NewReader(strings.Repeat("a", 3000)))
	gw, done := guardFront(p, rec, req)
	p.HandleDynamicRoute(gw, req, "203.0.113.5")
	if rest, err := io.ReadAll(req.Body); err != nil || len(rest) != 3000 {
		t.Fatalf("the upstream got %d of 3000 bytes (%v)", len(rest), err)
	}
	gw.WriteHeader(200)
	done()
	if c := rec.Header().Get("Connection"); c != "" {
		t.Fatalf("a body read to its end must keep the connection, got Connection: %q", c)
	}
	if d := rec.deadlines(); len(d) != 0 {
		t.Fatalf("a deadline was put on a connection whose body was read to its end: %v", d)
	}
}

// The end of a request that left its body unread: the read on the client is
// ended by a deadline, the pump is gone before the router returns, the client
// had its grace, and net/http gets its own body back.
func TestReleaseEndsTheReadOfAClientThatStopped(t *testing.T) {
	setVar(t, &sniffBodyWait, 50*time.Millisecond)
	setVar(t, &sniffExitGrace, 200*time.Millisecond)
	body := newStallBody("user=a", false)
	rec := &connRecorder{ResponseRecorder: httptest.NewRecorder(), body: body}
	_, gw, req, done := guardedPOST(t, body, rec, 1)
	if n := goroutinesLike("(*bodyTee).pump"); n != 1 {
		t.Fatalf("%d pumps while the client is silent, want 1", n)
	}
	gw.WriteHeader(401) // the upstream answered early
	start := time.Now()
	done()
	took := time.Since(start)
	if n := goroutinesLike("(*bodyTee).pump"); n != 0 {
		t.Fatalf("the router returned while %d pump(s) still read the client", n)
	}
	d := rec.deadlines()
	if len(d) != 1 {
		t.Fatalf("%d read deadlines set at the end of the request, want 1: %v", len(d), d)
	}
	if took < 150*time.Millisecond || took > 1500*time.Millisecond {
		t.Fatalf("the end of the request took %v: the grace is 200 ms", took)
	}
	if req.Body != io.ReadCloser(body) {
		t.Fatalf("net/http was not given its own body back: %T", req.Body)
	}
	if rec.Header().Get("Connection") != "close" || rec.Code != 401 {
		t.Fatalf("answer %d, Connection %q", rec.Code, rec.Header().Get("Connection"))
	}
}

// A route that returns without writing: the header net/http writes for it also closes.
func TestReleaseClosesTheConnectionWhenNothingWasWritten(t *testing.T) {
	setVar(t, &sniffBodyWait, 50*time.Millisecond)
	setVar(t, &sniffExitGrace, 50*time.Millisecond)
	body := newStallBody("user=a", false)
	rec := &connRecorder{ResponseRecorder: httptest.NewRecorder(), body: body}
	_, _, _, done := guardedPOST(t, body, rec, 1)
	done()
	if rec.Header().Get("Connection") != "close" {
		t.Fatalf("Connection %q after a route that wrote nothing and left the body unread", rec.Header().Get("Connection"))
	}
}

// A writer that cannot take a read deadline (a stream): the source is closed
// from the side, which ends the pump's read, and the router still returns.
func TestReleaseClosesTheSourceWhenTheWriterHasNoDeadline(t *testing.T) {
	setVar(t, &sniffBodyWait, 50*time.Millisecond)
	setVar(t, &sniffExitGrace, 100*time.Millisecond)
	body := newStallBody("user=a", true) // Close wakes the read
	rec := httptest.NewRecorder()        // no SetReadDeadline
	_, gw, _, done := guardedPOST(t, body, rec, 2)
	gw.WriteHeader(401)
	done()
	if n := goroutinesLike("(*bodyTee).pump"); n != 0 {
		t.Fatalf("%d pump(s) left", n)
	}
	if body.closes.Load() == 0 {
		t.Fatal("the source was never closed")
	}
}

// The router never waits for a pump that cannot be woken, longer than the grace
// and two seconds.
func TestReleaseIsBounded(t *testing.T) {
	setVar(t, &sniffBodyWait, 50*time.Millisecond)
	setVar(t, &sniffExitGrace, 100*time.Millisecond)
	body := newStallBody("user=a", false) // nothing wakes this read
	rec := httptest.NewRecorder()
	_, _, _, done := guardedPOST(t, body, rec, 1)
	start := time.Now()
	done()
	if took := time.Since(start); took > 4*time.Second {
		t.Fatalf("the end of the request waited %v for a client", took)
	}
	body.expire() // let the pump go
	deadline := time.Now().Add(3 * time.Second)
	for goroutinesLike("(*bodyTee).pump") != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := goroutinesLike("(*bodyTee).pump"); n != 0 {
		t.Fatalf("%d pump(s) left after the client went", n)
	}
}

// A hijacked connection is the hijacker's: the guard leaves it alone.
type hijackRecorder struct {
	*connRecorder
	hijacked bool
}

func (h *hijackRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h.hijacked = true
	c1, c2 := net.Pipe()
	c2.Close()
	return c1, nil, nil
}

func TestHijackedConnectionIsLeftAlone(t *testing.T) {
	setVar(t, &sniffBodyWait, 50*time.Millisecond)
	setVar(t, &sniffExitGrace, 50*time.Millisecond)
	body := newStallBody("user=a", false)
	rec := &hijackRecorder{connRecorder: &connRecorder{ResponseRecorder: httptest.NewRecorder(), body: body}}
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotImplemented) })
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 64
	req := httptest.NewRequest("POST", "http://example.com/upload", nil)
	req.Body, req.ContentLength = body, 5000
	gw, done := guardFront(p, rec, req)
	p.HandleDynamicRoute(gw, req, "203.0.113.5")
	hj, ok := gw.(http.Hijacker)
	if !ok {
		t.Fatal("the guarded writer lost the Hijacker of the real one")
	}
	if _, _, err := hj.Hijack(); err != nil || !rec.hijacked {
		t.Fatalf("hijack: %v (reached the real writer: %v)", err, rec.hijacked)
	}
	done()
	if d := rec.deadlines(); len(d) != 0 {
		t.Fatalf("a deadline was put on a hijacked connection: %v", d)
	}
	body.expire()
}

// The wrapper offers what the real writer offers, no more, and
// http.ResponseController reaches through it.
func TestGuardedWriterKeepsTheInterfacesOfTheRealOne(t *testing.T) {
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotImplemented) })
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 64
	req := httptest.NewRequest("POST", "http://example.com/upload", strings.NewReader("a=1"))

	plain := &connRecorder{ResponseRecorder: httptest.NewRecorder(), body: newStallBody("", false)}
	gw, done := guardFront(p, plain, req)
	defer done()
	if gw == http.ResponseWriter(plain) {
		t.Fatal("a route that reads a body prefix must be guarded")
	}
	if _, ok := gw.(http.Hijacker); ok {
		t.Fatal("the guarded writer offers Hijack although the real writer has none (a stream)")
	}
	if _, ok := gw.(http.Flusher); !ok {
		t.Fatal("the guarded writer lost Flush")
	}
	if err := http.NewResponseController(gw).SetReadDeadline(time.Now().Add(time.Hour)); err != nil || len(plain.deadlines()) != 1 {
		t.Fatalf("http.ResponseController does not reach the real writer through the guard: %v", err)
	}
	hj := &hijackRecorder{connRecorder: plain}
	gw2, done2 := guardFront(p, hj, req)
	defer done2()
	if _, ok := gw2.(http.Hijacker); !ok {
		t.Fatal("the guarded writer lost the Hijacker of the real one")
	}
}

// Nothing is wrapped, so nothing changes, unless a plugin of the route reads a body prefix.
func TestGuardOnlyWhenAPluginReadsTheBody(t *testing.T) {
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotImplemented) })
	defer stop()
	m := &Manager{tagPluginList: map[string][]*Plugin{"waf": {p}}}
	post := func() *http.Request {
		return httptest.NewRequest("POST", "http://example.com/upload", strings.NewReader("a=1"))
	}
	rec := httptest.NewRecorder()
	check := func(name string, w http.ResponseWriter, guarded bool) {
		t.Helper()
		if got := w != http.ResponseWriter(rec); got != guarded {
			t.Fatalf("%s: guarded=%v, want %v", name, got, guarded)
		}
	}
	p.Spec.DynamicCaptureSniffBodyKB = 0
	check("plugin without a body prefix", m.GuardResponse(rec, post(), []string{"waf"}), false)
	p.Spec.DynamicCaptureSniffBodyKB = 64
	check("no tags", m.GuardResponse(rec, post(), nil), false)
	check("another tag", m.GuardResponse(rec, post(), []string{"other"}), false)
	check("no body", m.GuardResponse(rec, httptest.NewRequest("GET", "http://example.com/", nil), []string{"waf"}), false)
	p.Enabled = false
	check("plugin disabled", m.GuardResponse(rec, post(), []string{"waf"}), false)
	p.Enabled = true
	check("tagged, body, prefix declared", m.GuardResponse(rec, post(), []string{"waf"}), true)
	// ReleaseResponse on a writer that is not guarded is a no-op.
	ReleaseResponse(rec)
}

// Uploads waiting for their prefix have a slot count of their own, bounded by
// the memory budget; beyond it a request passes on unsniffed with its body untouched.
func TestWaitingUploadsAreBounded(t *testing.T) {
	setVar(t, &sniffMaxWaiting, 4)
	setVar(t, &sniffMaxConcurrent, 2) // its floor of 4 is also the floor of the wait cap
	setVar(t, &sniffBodyWait, 800*time.Millisecond)
	if got := sniffWaitCap(64 << 10); got != 4 {
		t.Fatalf("wait cap %d, want 4", got)
	}
	if got := sniffWaitCap(64 << 10); got < sniffConcurrencyCap(64<<10) {
		t.Fatalf("wait cap %d below the sniff call cap", got)
	}
	setVar(t, &sniffMaxWaiting, 1024)
	setVar(t, &sniffMaxConcurrent, 64)
	if got := sniffWaitCap(1 << 20); got != sniffMemoryBudget/(1<<20) {
		t.Fatalf("1 MiB prefix: wait cap %d, want the memory budget to bind (%d)", got, sniffMemoryBudget/(1<<20))
	}
	if got := sniffWaitCap(64 << 10); got != 1024 {
		t.Fatalf("64 KiB prefix: wait cap %d, want 1024", got)
	}
	setVar(t, &sniffMaxWaiting, 4)
	setVar(t, &sniffMaxConcurrent, 2)

	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotImplemented) })
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 64
	type result struct {
		handled bool
		read    int32
	}
	res := make(chan result, 6)
	bodies := make([]*stallBody, 6)
	for i := range bodies {
		bodies[i] = newStallBody("x", true)
		b := bodies[i]
		req := httptest.NewRequest("POST", "http://example.com/upload", nil)
		req.Body, req.ContentLength = b, 5000
		go func() {
			gw, done := guardFront(p, httptest.NewRecorder(), req)
			defer done()
			handled, _ := p.HandleDynamicRoute(gw, req, "203.0.113.5")
			res <- result{handled, b.reads.Load()}
		}()
		time.Sleep(30 * time.Millisecond) // in order: the first four wait, the others pass at once
	}
	passed := 0
	deadline := time.After(250 * time.Millisecond)
loop:
	for {
		select {
		case r := <-res:
			passed++
			if r.read != 0 {
				t.Fatal("a request beyond the wait cap had its body read")
			}
		case <-deadline:
			break loop
		}
	}
	if passed != 2 {
		t.Fatalf("%d requests passed on at once, want the 2 beyond the cap", passed)
	}
	if n := p.sniffWaiting.Load(); n != 4 {
		t.Fatalf("%d waiting, want 4", n)
	}
	if n := p.sniffInflight.Load(); n != 0 {
		t.Fatalf("%d sniff calls in flight while the uploads only wait for their prefix", n)
	}
	for _, b := range bodies {
		b.expire() // the clients go
	}
	for i := 0; i < 4; i++ {
		<-res
	}
	if n := p.sniffWaiting.Load(); n != 0 {
		t.Fatalf("%d waiting after all ended", n)
	}
}

// The tee knows when the body was read to its end, whoever read it.
func TestBodyTeeSawEOF(t *testing.T) {
	// the pump reaches the end: a small body
	tee := newBodyTee(io.NopCloser(strings.NewReader("hello")), 100)
	<-tee.done
	if !tee.sawEOF() {
		t.Fatal("a body that fits the buffer was read to its end by the pump")
	}
	// the pump stops at its limit: the consumer reaches the end later
	tee = newBodyTee(io.NopCloser(strings.NewReader(strings.Repeat("a", 1000))), 100)
	<-tee.done
	if tee.sawEOF() {
		t.Fatal("the pump stopped at its limit with the body not yet at its end")
	}
	if _, err := io.ReadAll(tee); err != nil {
		t.Fatal(err)
	}
	if !tee.sawEOF() {
		t.Fatal("the consumer read the rest to its end")
	}
	// a failing source is not "read to its end"
	tee = newBodyTee(io.NopCloser(io.MultiReader(strings.NewReader("ab"), iotestErrReader{})), 100)
	<-tee.done
	if tee.sawEOF() {
		t.Fatal("a body that failed was not read to its end")
	}
}

type iotestErrReader struct{}

func (iotestErrReader) Read([]byte) (int, error) { return 0, errors.New("reset") }

// HTTP/2: the upstream answers early to a client that stopped sending; the
// stream's answer arrives and nothing is left running.
func TestEarlyAnswerOverHTTP2WithAStalledBody(t *testing.T) {
	setVar(t, &sniffBodyWait, 300*time.Millisecond)
	g := newKARig(t, kaEarly, 401, 64, "")
	g.front.EnableHTTP2 = true
	g.front.StartTLS()
	t.Cleanup(g.front.Close)
	client := g.front.Client()
	warmReq, _ := http.NewRequest("GET", g.front.URL+"/warm", nil)
	if resp, err := client.Do(warmReq); err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	client.Transport.(*http.Transport).CloseIdleConnections()
	time.Sleep(100 * time.Millisecond)
	fds, gor := fdCount(), runtime_goroutines()

	pr, pw := io.Pipe()
	go func() {
		pw.Write(pattern(4096)) // then nothing: the client stopped
	}()
	req, _ := http.NewRequest("POST", g.front.URL+"/upload", pr)
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTP/2: no answer for a stalled upload: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.StatusCode != 401 {
		t.Fatalf("got %s %d, want HTTP/2 401", resp.Proto, resp.StatusCode)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("the answer took %v", took)
	}
	if c := resp.Header.Get("Connection"); c != "" {
		t.Fatalf("an HTTP/2 response must not carry a Connection header, got %q", c)
	}
	pw.Close()
	client.Transport.(*http.Transport).CloseIdleConnections()
	settles(t, gor, "after the HTTP/2 early answer")
	settlesFDs(t, fds, "after the HTTP/2 early answer")
}

// A plugin that has all its sniff calls in flight is not waited for: an upload
// is passed on at once, with its body untouched, not held for a prefix first.
func TestUploadIsNotHeldForAPluginThatIsSaturated(t *testing.T) {
	setVar(t, &sniffMaxConcurrent, 4)
	setVar(t, &sniffBodyWait, 5*time.Second)
	release := make(chan struct{})
	var once sync.Once
	open := func() { once.Do(func() { close(release) }) }
	defer open()
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.WriteHeader(http.StatusNotImplemented)
	})
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 64
	for i := 0; i < 4; i++ { // fill the four slots with calls the plugin does not answer
		go p.HandleDynamicRoute(newRecorder(), httptest.NewRequest("GET", "http://example.com/", nil), "203.0.113.5")
	}
	deadline := time.Now().Add(3 * time.Second)
	for p.sniffInflight.Load() < 4 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if p.sniffInflight.Load() != 4 {
		t.Fatalf("%d sniff calls in flight, want 4", p.sniffInflight.Load())
	}
	body := newStallBody("x", true)
	req := httptest.NewRequest("POST", "http://example.com/upload", nil)
	req.Body, req.ContentLength = body, 5000
	gw, done := guardFront(p, newRecorder(), req)
	defer done()
	start := time.Now()
	handled, _ := p.HandleDynamicRoute(gw, req, "203.0.113.5")
	if handled || time.Since(start) > time.Second {
		t.Fatalf("handled=%v after %v: an upload was held for the prefix although every sniff slot is taken", handled, time.Since(start))
	}
	if body.reads.Load() != 0 || p.sniffWaiting.Load() != 0 {
		t.Fatalf("%d body reads, %d waiting: the body must be left alone", body.reads.Load(), p.sniffWaiting.Load())
	}
	open()
}
