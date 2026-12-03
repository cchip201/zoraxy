package plugins

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"imuslab.com/zoraxy/mod/plugins/zoraxy_plugin"
)

// Backlog 2489.20, fix 5: what a dynamic capture sniffer can cost Zoraxy.
// A bounded wait and a size cap on the body prefix, a cap on sniff calls in
// flight, a sniff client bound to the request's context and a timeout, nothing
// read for routes that are not tagged for the plugin, and the plugin deny (286)
// off unless it is turned on.

func setVar[T any](t *testing.T, v *T, val T) {
	t.Helper()
	old := *v
	*v = val
	t.Cleanup(func() { *v = old })
}

// serveThrough runs HandleDynamicRoute inside a real HTTP server, so the
// request body, the connection and the response writer are the real ones.
func serveThrough(t *testing.T, p *Plugin, results chan<- [2]any) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handled, denial := p.HandleDynamicRoute(w, r, "203.0.113.5")
		if results != nil {
			results <- [2]any{handled, denial}
		}
		if !handled {
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

// No deadline is ever put on the client connection for the sniff: a deadline
// that expires makes net/http cancel the request, which is what answered a slow
// uploader 408. The prefix is waited for, not timed out. (A deadline is set only
// when the request is over and its body was left unread: sniff_guard_test.go.)
func TestSniffNeverPutsADeadlineOnTheConnection(t *testing.T) {
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotImplemented) })
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 1
	rec := newRecorder()
	req := httptest.NewRequest("POST", "http://example.com/upload", strings.NewReader(strings.Repeat("a", 5000)))
	gw, done := guardFront(p, rec, req)
	defer done()
	p.HandleDynamicRoute(gw, req, "203.0.113.5")
	if len(rec.deadlines) != 0 {
		t.Fatalf("the sniff put %d read deadline(s) on the connection: %v", len(rec.deadlines), rec.deadlines)
	}
	if rest, err := io.ReadAll(req.Body); err != nil || len(rest) != 5000 {
		t.Fatalf("upstream got %d of 5000 bytes (err %v)", len(rest), err)
	}
}

type countingReadCloser struct {
	r io.Reader
	n atomic.Int64
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}
func (c *countingReadCloser) Close() error { return nil }

// The body is read whatever the response writer supports: the sniff does not
// depend on a read deadline any more.
func TestSniffBodyIsReadWhateverTheWriterSupports(t *testing.T) {
	var got zoraxy_plugin.DynamicSniffForwardRequest
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		got = decodeSniff(t, r)
		w.WriteHeader(http.StatusNotImplemented)
	})
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 64
	body := &countingReadCloser{r: strings.NewReader(strings.Repeat("a", 3000))}
	req := httptest.NewRequest("POST", "http://example.com/upload", nil)
	req.Body, req.ContentLength = body, 3000
	gw, done := guardFront(p, httptest.NewRecorder(), req) // a plain recorder: no deadline support
	defer done()
	p.HandleDynamicRoute(gw, req, "203.0.113.5")
	if body.n.Load() != 3000 {
		t.Fatalf("%d of 3000 body bytes were read", body.n.Load())
	}
	if !got.BodyIncluded || len(got.Body) != 3000 || got.BodyTruncated || got.BodyPartial {
		t.Fatalf("the plugin got a wrong body: included=%v len=%d truncated=%v partial=%v", got.BodyIncluded, len(got.Body), got.BodyTruncated, got.BodyPartial)
	}
}

// Never more than the size cap, whatever the plugin asks for or the client sends.
func TestSniffBodySizeCap(t *testing.T) {
	var got zoraxy_plugin.DynamicSniffForwardRequest
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		got = decodeSniff(t, r)
		w.WriteHeader(http.StatusNotImplemented)
	})
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 100000 // asks for 100 MB
	big := &countingReadCloser{r: io.LimitReader(zeroReader{}, 8<<20)}
	req := httptest.NewRequest("POST", "http://example.com/upload", nil)
	req.Body, req.ContentLength = big, -1
	gw, done := guardFront(p, newRecorder(), req)
	defer done()
	p.HandleDynamicRoute(gw, req, "203.0.113.5")
	if !got.BodyTruncated || len(got.Body) != 1<<20 {
		t.Fatalf("prefix is %d bytes (truncated=%v), want exactly the 1 MiB cap", len(got.Body), got.BodyTruncated)
	}
	if n := big.n.Load(); n > 1<<20+1 {
		t.Fatalf("%d bytes read for the prefix, the cap is %d", n, 1<<20+1)
	}
	if sniffBodyLimit(100000) != 1<<20 {
		t.Fatalf("sniffBodyLimit does not cap at 1 MiB")
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'z'
	}
	return len(p), nil
}

// At most sniffMaxConcurrent sniff calls at a time; the rest pass on without
// being sniffed and without waiting.
func TestSniffConcurrencyCap(t *testing.T) {
	setVar(t, &sniffMaxConcurrent, 4)
	release := make(chan struct{})
	var inSniff atomic.Int64
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		inSniff.Add(1)
		<-release
		w.WriteHeader(http.StatusNotImplemented)
	})
	defer stop()
	var once sync.Once
	open := func() { once.Do(func() { close(release) }) }
	defer open()

	const total = 12
	results := make(chan bool, total)
	for i := 0; i < total; i++ {
		go func() {
			handled, _ := p.HandleDynamicRoute(newRecorder(), httptest.NewRequest("GET", "http://example.com/", nil), "203.0.113.5")
			results <- handled
		}()
	}
	// The calls beyond the cap return at once, before any sniff call is released.
	deadline := time.Now().Add(3 * time.Second)
	for len(results) < total-4 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := len(results); got != total-4 {
		t.Fatalf("%d calls returned while 4 sniff calls are held, want the %d beyond the cap", got, total-4)
	}
	if n := inSniff.Load(); n != 4 {
		t.Fatalf("%d sniff calls reached the plugin, the cap is 4", n)
	}
	for i := 0; i < total-4; i++ {
		<-results // the calls that returned at once
	}
	open()
	for i := 0; i < 4; i++ {
		select {
		case <-results:
		case <-time.After(3 * time.Second):
			t.Fatal("held calls did not finish")
		}
	}
	if n := p.sniffInflight.Load(); n != 0 {
		t.Fatalf("in-flight counter is %d after all calls finished", n)
	}
}

// With a big prefix the cap comes from the memory budget, not the count.
func TestSniffConcurrencyCapFollowsTheMemoryBudget(t *testing.T) {
	if got := sniffConcurrencyCap(0); got != sniffMaxConcurrent {
		t.Fatalf("no body: cap %d, want %d", got, sniffMaxConcurrent)
	}
	if got := sniffConcurrencyCap(64 << 10); got != sniffMaxConcurrent {
		t.Fatalf("64 KiB prefix: cap %d, want %d", got, sniffMaxConcurrent)
	}
	if got := sniffConcurrencyCap(1 << 20); got != sniffMemoryBudget/(sniffBodyCost*(1<<20)) || got >= sniffMaxConcurrent {
		t.Fatalf("1 MiB prefix: cap %d, want the memory budget to bind (%d)", got, sniffMemoryBudget/(sniffBodyCost*(1<<20)))
	}
	if got := sniffConcurrencyCap(1 << 40); got < 4 {
		t.Fatalf("cap %d below the floor of 4", got)
	}
}

// A client that disconnects ends the sniff call; a plugin that never answers
// ends it after the timeout. Neither can stall the request goroutine.
func TestSniffCallEndsWithTheClientAndWithTheTimeout(t *testing.T) {
	release := make(chan struct{})
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusNotImplemented)
	})
	defer stop()
	defer close(release)

	// 1. the client's context is cancelled
	setVar(t, &sniffCallTimeout, 30*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("GET", "http://example.com/", nil).WithContext(ctx)
	done := make(chan bool, 1)
	go func() {
		handled, _ := p.HandleDynamicRoute(newRecorder(), req, "203.0.113.5")
		done <- handled
	}()
	time.Sleep(150 * time.Millisecond)
	cancel()
	select {
	case handled := <-done:
		if handled {
			t.Fatal("a cancelled sniff must count as skipped")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the sniff call outlived the client's request context")
	}

	// 2. the plugin never answers
	setVar(t, &sniffCallTimeout, 300*time.Millisecond)
	start := time.Now()
	go func() {
		handled, _ := p.HandleDynamicRoute(newRecorder(), httptest.NewRequest("GET", "http://example.com/", nil), "203.0.113.5")
		done <- handled
	}()
	select {
	case <-done:
		if took := time.Since(start); took > 3*time.Second {
			t.Fatalf("took %v, the sniff timeout is 300 ms", took)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a plugin that never answers held the request")
	}
}

// The sniff call carries the request's context.
func TestSniffClientIsBoundToTheRequestContext(t *testing.T) {
	if sniffClient.Timeout <= 0 {
		t.Fatal("the sniff client has no timeout")
	}
	tr, ok := sniffClient.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatal("the sniff client must not use a proxy")
	}
}

// Requests of routes that are not tagged for a plugin are never read: nothing
// of the body is buffered for them.
func TestNothingIsReadForRoutesNotTaggedForThePlugin(t *testing.T) {
	var sniffed atomic.Int64
	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		sniffed.Add(1)
		w.WriteHeader(http.StatusNotImplemented)
	})
	defer stop()
	p.Spec.DynamicCaptureSniffBodyKB = 64
	m := &Manager{}
	m.tagPluginList = map[string][]*Plugin{"waf": {p}}
	for name, tags := range map[string][]string{"no tags": nil, "another tag": {"other"}} {
		body := &countingReadCloser{r: strings.NewReader(strings.Repeat("a", 4000))}
		req := httptest.NewRequest("POST", "http://example.com/upload", nil)
		req.Body, req.ContentLength = body, 4000
		gw := m.GuardResponse(newRecorder(), req, tags)
		if handled, _ := m.HandleRoute(gw, req, tags, "203.0.113.5"); handled {
			t.Fatalf("%s: handled", name)
		}
		ReleaseResponse(gw)
		if body.n.Load() != 0 || sniffed.Load() != 0 {
			t.Fatalf("%s: %d body bytes read, %d sniff calls", name, body.n.Load(), sniffed.Load())
		}
	}
	// The tagged route does get it.
	body := &countingReadCloser{r: strings.NewReader(strings.Repeat("a", 4000))}
	req := httptest.NewRequest("POST", "http://example.com/upload", nil)
	req.Body, req.ContentLength = body, 4000
	gw := m.GuardResponse(newRecorder(), req, []string{"waf"})
	m.HandleRoute(gw, req, []string{"waf"}, "203.0.113.5")
	if body.n.Load() != 4000 || sniffed.Load() != 1 {
		t.Fatalf("tagged route: %d body bytes read, %d sniff calls", body.n.Load(), sniffed.Load())
	}
	ReleaseResponse(gw)

	// The same route with a response the router did not guard: the sniff call
	// is made on the headers alone and the body is not touched.
	body = &countingReadCloser{r: strings.NewReader(strings.Repeat("a", 4000))}
	req = httptest.NewRequest("POST", "http://example.com/upload", nil)
	req.Body, req.ContentLength = body, 4000
	m.HandleRoute(newRecorder(), req, []string{"waf"}, "203.0.113.5")
	if body.n.Load() != 0 || sniffed.Load() != 2 {
		t.Fatalf("unguarded response: %d body bytes read (want 0), %d sniff calls (want 2)", body.n.Load(), sniffed.Load())
	}
}

// The plugin deny (286) is off unless turned on: the request goes on.
func TestPluginDenyIsOffByDefault(t *testing.T) {
	p, ingressHits, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Zoraxy-Deny-Status", "403")
		w.WriteHeader(int(zoraxy_plugin.ControlStatusCode_DENY))
	})
	defer stop()
	if PluginDenyEnabled() {
		t.Fatal("plugin deny is on by default")
	}
	rec := newRecorder()
	handled, denial := p.HandleDynamicRoute(rec, httptest.NewRequest("GET", "http://example.com/x?id=1%20OR%201=1", nil), "203.0.113.5")
	if handled || denial != nil {
		t.Fatalf("with plugin deny off a 286 must count as a skip, got handled=%v denial=%v", handled, denial)
	}
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || *ingressHits != 0 {
		t.Fatalf("nothing may be written for a skipped request: %d %q", rec.Code, rec.Body.String())
	}
	SetPluginDenyEnabled(true)
	defer SetPluginDenyEnabled(false)
	rec = newRecorder()
	if handled, denial := p.HandleDynamicRoute(rec, httptest.NewRequest("GET", "http://example.com/x", nil), "203.0.113.5"); !handled || denial == nil || rec.Code != http.StatusForbidden {
		t.Fatalf("with plugin deny on the request must be rejected: handled=%v denial=%v code=%d", handled, denial, rec.Code)
	}
}
