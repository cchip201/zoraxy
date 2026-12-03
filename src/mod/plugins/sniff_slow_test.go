package plugins

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync"
	"testing"
	"time"

	"imuslab.com/zoraxy/mod/dynamicproxy/dpcore"
	"imuslab.com/zoraxy/mod/plugins/zoraxy_plugin"
)

// Backlog 2489.32 D: the WAF must never fail a slow upload. A tagged route
// never answers a client an error because of the body sniff, whatever the
// upload speed or size: the plugin gets what arrived within the wait (marked
// partial) and the upload streams on to the upstream untouched.
//
// The rig is a real server in front of a real dpcore reverse proxy, as Zoraxy
// has it: HandleDynamicRoute first, the proxy when the plugin did not take the
// request. Times are scaled down (a wait of 500 ms instead of 10 s); the lab
// run uses the real 10 s.

type sniffRecord struct {
	at        time.Time
	included  bool
	body      []byte
	truncated bool
	partial   bool
}

type upstreamRecord struct {
	at   time.Time // the upstream handler started
	done time.Time // the whole body was read
	len  int
	sum  [32]byte
}

type slowRig struct {
	plugin *Plugin
	front  *httptest.Server
	mu     sync.Mutex
	sniffs []sniffRecord
	ups    []upstreamRecord
	denyIf string // the sniff plugin answers 286 when the body contains this
}

func (g *slowRig) sniffed() []sniffRecord {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]sniffRecord(nil), g.sniffs...)
}

func (g *slowRig) upstreamSaw() []upstreamRecord {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]upstreamRecord(nil), g.ups...)
}

// newSlowRig builds the rig. The sniff plugin records each call and skips (501),
// or denies (286) when denyIf is set and the prefix contains it.
func newSlowRig(t *testing.T, denyIf string) *slowRig {
	t.Helper()
	g := &slowRig{denyIf: denyIf}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := upstreamRecord{at: time.Now()}
		h := sha256.New()
		n, err := io.Copy(h, r.Body)
		rec.done = time.Now()
		rec.len = int(n)
		copy(rec.sum[:], h.Sum(nil))
		g.mu.Lock()
		g.ups = append(g.ups, rec)
		g.mu.Unlock()
		if err != nil {
			return
		}
		w.Header().Set("X-Upstream", "yes")
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, "upstream-ok %d", n)
	}))
	t.Cleanup(upstream.Close)
	upURL, _ := url.Parse(upstream.URL)

	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		got := decodeSniff(t, r)
		g.mu.Lock()
		g.sniffs = append(g.sniffs, sniffRecord{at: time.Now(), included: got.BodyIncluded, body: got.Body, truncated: got.BodyTruncated, partial: got.BodyPartial})
		g.mu.Unlock()
		if g.denyIf != "" && bytes.Contains(got.Body, []byte(g.denyIf)) {
			w.WriteHeader(int(zoraxy_plugin.ControlStatusCode_DENY))
			return
		}
		w.WriteHeader(http.StatusNotImplemented)
	})
	t.Cleanup(stop)
	p.Spec.DynamicCaptureSniffBodyKB = 64
	g.plugin = p

	core := dpcore.NewDynamicProxyCore(upURL, "", &dpcore.DpcoreOptions{})
	g.front = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w, done := guardFront(p, w, r) // as the router does before plugin routing
		defer done()
		if handled, _ := p.HandleDynamicRoute(w, r, "203.0.113.5"); handled {
			return
		}
		core.ServeHTTP(w, r, &dpcore.ResponseRewriteRuleSet{UseTLS: false, OriginalHost: r.Host, ProxyDomain: upURL.Host})
	}))
	return g
}

func (g *slowRig) start(t *testing.T) string {
	g.front.Start()
	t.Cleanup(g.front.Close)
	return g.front.Listener.Addr().String()
}

type uploadStep struct {
	after time.Duration // pause before this piece
	data  []byte
}

// pattern is a deterministic body, so a byte out of place shows.
func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('a' + (i*7+i/251)%26)
	}
	return b
}

func concat(steps []uploadStep) []byte {
	var all []byte
	for _, s := range steps {
		all = append(all, s.data...)
	}
	return all
}

type rawResult struct {
	status  int
	proto   string
	body    string
	upstrip string
	err     error
	took    time.Duration
}

// rawPost sends the steps over a plain TCP connection to addr as one POST
// (Content-Length, or chunked) and reads the answer concurrently, so an early
// answer (the 408 of the old code) is seen even while the client still writes.
func rawPost(addr string, chunked bool, steps []uploadStep) rawResult {
	start := time.Now()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return rawResult{err: err}
	}
	defer conn.Close()
	total := len(concat(steps))
	head := "POST /upload HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n"
	if chunked {
		head += "Transfer-Encoding: chunked\r\n\r\n"
	} else {
		head += fmt.Sprintf("Content-Length: %d\r\n\r\n", total)
	}
	out := make(chan rawResult, 1)
	go func() {
		conn.SetReadDeadline(time.Now().Add(40 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			out <- rawResult{err: err, took: time.Since(start)}
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		out <- rawResult{status: resp.StatusCode, proto: resp.Proto, body: string(b), upstrip: resp.Header.Get("X-Upstream"), took: time.Since(start)}
	}()
	io.WriteString(conn, head)
	for _, s := range steps {
		time.Sleep(s.after)
		if chunked {
			fmt.Fprintf(conn, "%x\r\n", len(s.data))
			conn.Write(s.data)
			io.WriteString(conn, "\r\n")
		} else {
			conn.Write(s.data) // a write error is the server having answered already
		}
	}
	if chunked {
		io.WriteString(conn, "0\r\n\r\n")
	}
	return <-out
}

func (g *slowRig) waitUpstream(t *testing.T, n int) []upstreamRecord {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if u := g.upstreamSaw(); len(u) >= n {
			return u
		}
		time.Sleep(10 * time.Millisecond)
	}
	return g.upstreamSaw()
}

// checkUpstreamGotIt is the core claim: the upstream received the upload
// byte for byte, and the client got the upstream's own status.
func checkUpstreamGotIt(t *testing.T, g *slowRig, res rawResult, sent []byte) {
	t.Helper()
	if res.err != nil {
		t.Fatalf("no answer: %v", res.err)
	}
	if res.status != http.StatusAccepted || res.upstrip != "yes" || !strings.HasPrefix(res.body, "upstream-ok") {
		t.Fatalf("the client got %d %q, want the upstream's own 202 (a sniff must not answer a client an error)", res.status, res.body)
	}
	ups := g.waitUpstream(t, 1)
	if len(ups) != 1 {
		t.Fatalf("the upstream saw %d requests, want 1", len(ups))
	}
	if ups[0].len != len(sent) || ups[0].sum != sha256.Sum256(sent) {
		t.Fatalf("the upstream got %d bytes (sha differs: %v), want the %d bytes sent, identical", ups[0].len, ups[0].sum != sha256.Sum256(sent), len(sent))
	}
}

// 1 KiB at a steady slow pace for three times the wait: the old code answered
// 408 once the wait had passed with under the prefix delivered.
func TestSlowSteadyUploadReachesTheUpstreamUnchanged(t *testing.T) {
	setVar(t, &sniffBodyWait, 500*time.Millisecond)
	g := newSlowRig(t, "")
	addr := g.start(t)
	var steps []uploadStep
	whole := pattern(15 * 1024)
	for i := 0; i < 15; i++ { // 15 KiB over about 1.5 s: the 64 KiB prefix can never arrive
		steps = append(steps, uploadStep{after: 100 * time.Millisecond, data: whole[i*1024 : (i+1)*1024]})
	}
	for _, chunked := range []bool{false, true} {
		g.mu.Lock()
		g.sniffs, g.ups = nil, nil
		g.mu.Unlock()
		started := time.Now()
		res := rawPost(addr, chunked, steps)
		checkUpstreamGotIt(t, g, res, concat(steps))

		sn := g.sniffed()
		if len(sn) != 1 {
			t.Fatalf("chunked=%v: %d sniff calls, want 1", chunked, len(sn))
		}
		if !sn[0].included || !sn[0].partial || !sn[0].truncated {
			t.Fatalf("chunked=%v: the late prefix must reach the plugin marked partial and truncated: %+v", chunked, sn[0])
		}
		if n := len(sn[0].body); n == 0 || n >= 15*1024 || !bytes.HasPrefix(concat(steps), sn[0].body) {
			t.Fatalf("chunked=%v: the plugin got %d bytes (prefix of the upload: %v)", chunked, n, bytes.HasPrefix(concat(steps), sn[0].body))
		}
		// It was forwarded after the wait, while the client was still uploading.
		up := g.upstreamSaw()[0]
		if d := sn[0].at.Sub(started); d < 400*time.Millisecond {
			t.Fatalf("chunked=%v: sniffed after %v, the wait is 500 ms", chunked, d)
		}
		if !up.at.Before(started.Add(res.took - 300*time.Millisecond)) {
			t.Fatalf("chunked=%v: the upstream request started at %v of %v: the upload was not streamed on", chunked, up.at.Sub(started), res.took)
		}
	}
}

// An upload that pauses mid-body for longer than the wait, then goes on.
func TestPausedUploadReachesTheUpstreamUnchanged(t *testing.T) {
	setVar(t, &sniffBodyWait, 400*time.Millisecond)
	g := newSlowRig(t, "")
	addr := g.start(t)
	whole := pattern(10000)
	steps := []uploadStep{
		{data: whole[:3000]},
		{after: 1200 * time.Millisecond, data: whole[3000:8000]}, // pause 3x the wait
		{after: 10 * time.Millisecond, data: whole[8000:]},
	}
	res := rawPost(addr, false, steps)
	checkUpstreamGotIt(t, g, res, concat(steps))
	sn := g.sniffed()
	if len(sn) != 1 || !sn[0].partial || len(sn[0].body) != 3000 {
		t.Fatalf("the plugin must get the 3000 bytes that arrived before the pause, marked partial: %+v", sn)
	}
}

// The client sends the headers and nothing else for three times the wait, then
// the body: the old code had long since answered 408.
func TestStalledStartIsForwardedAfterTheWait(t *testing.T) {
	setVar(t, &sniffBodyWait, 300*time.Millisecond)
	g := newSlowRig(t, "")
	addr := g.start(t)
	steps := []uploadStep{{after: 900 * time.Millisecond, data: pattern(4096)}}
	res := rawPost(addr, false, steps)
	checkUpstreamGotIt(t, g, res, concat(steps))
	sn := g.sniffed()
	if len(sn) != 1 || !sn[0].included || !sn[0].partial || len(sn[0].body) != 0 {
		t.Fatalf("with nothing delivered the plugin must still get an (empty) partial body: %+v", sn)
	}
}

// A fast upload is not held back by the wait, is inspected up to the 64 KiB
// prefix and reaches the upstream whole.
func TestFastUploadIsInspectedAndNotHeld(t *testing.T) {
	setVar(t, &sniffBodyWait, 5*time.Second) // a fast upload must never sit this out
	g := newSlowRig(t, "")
	addr := g.start(t)
	body := pattern(200 * 1024)
	start := time.Now()
	res := rawPost(addr, false, []uploadStep{{data: body}})
	checkUpstreamGotIt(t, g, res, body)
	if res.took > 2*time.Second {
		t.Fatalf("a fast upload took %v with a wait of 5 s: it was held for the wait", res.took)
	}
	sn := g.sniffed()
	if len(sn) != 1 || len(sn[0].body) != 65536 || !sn[0].truncated || sn[0].partial {
		t.Fatalf("want a 65536 byte truncated, not partial, prefix: %d calls %+v", len(sn), len(sn[0].body))
	}
	if !bytes.Equal(sn[0].body, body[:65536]) {
		t.Fatal("the prefix is not the first 64 KiB of the upload")
	}
	if g.sniffed()[0].at.Sub(start) > time.Second {
		t.Fatal("the sniff call was held")
	}
}

// A body that is complete within the prefix: not partial, not truncated.
func TestSmallUploadIsComplete(t *testing.T) {
	g := newSlowRig(t, "")
	addr := g.start(t)
	for _, chunked := range []bool{false, true} {
		g.mu.Lock()
		g.sniffs, g.ups = nil, nil
		g.mu.Unlock()
		steps := []uploadStep{{data: pattern(700)}}
		res := rawPost(addr, chunked, steps)
		checkUpstreamGotIt(t, g, res, concat(steps))
		sn := g.sniffed()
		if len(sn) != 1 || len(sn[0].body) != 700 || sn[0].truncated || sn[0].partial {
			t.Fatalf("chunked=%v: a complete small body must arrive complete: %+v", chunked, sn)
		}
	}
}

// Blocking mode (deny on): a benign slow upload is forwarded, never 408;
// a late prefix that already shows an attack is still refused on what arrived.
func TestSlowUploadInBlockModeDegradesToPartialForward(t *testing.T) {
	enableDeny(t)
	setVar(t, &sniffBodyWait, 400*time.Millisecond)
	g := newSlowRig(t, "' OR 1=1")
	addr := g.start(t)

	benign := []uploadStep{{data: pattern(2000)}, {after: 900 * time.Millisecond, data: pattern(3000)}}
	res := rawPost(addr, false, benign)
	checkUpstreamGotIt(t, g, res, concat(benign))

	g.mu.Lock()
	g.sniffs, g.ups = nil, nil
	g.mu.Unlock()
	evil := []uploadStep{{data: []byte("user=admin' OR 1=1--")}, {after: 900 * time.Millisecond, data: pattern(3000)}}
	res = rawPost(addr, false, evil)
	if res.err != nil || res.status != http.StatusForbidden {
		t.Fatalf("an attack in the arrived prefix must still be refused 403, got %+v", res)
	}
	if n := len(g.upstreamSaw()); n != 0 {
		t.Fatalf("the refused request reached the upstream %d time(s)", n)
	}
}

// HTTP/2: the request body is a stream of DATA frames and the response writer's
// read deadline is a stream timer. A slow upload must go through there too.
func TestSlowUploadOverHTTP2(t *testing.T) {
	setVar(t, &sniffBodyWait, 500*time.Millisecond)
	g := newSlowRig(t, "")
	g.front.EnableHTTP2 = true
	g.front.StartTLS()
	t.Cleanup(g.front.Close)
	client := g.front.Client()

	var steps []uploadStep
	whole := pattern(12 * 1024)
	for i := 0; i < 12; i++ {
		steps = append(steps, uploadStep{after: 100 * time.Millisecond, data: whole[i*1024 : (i+1)*1024]})
	}
	sent := concat(steps)
	pr, pw := io.Pipe()
	go func() {
		for _, s := range steps {
			time.Sleep(s.after)
			pw.Write(s.data)
		}
		pw.Close()
	}()
	req, _ := http.NewRequest("POST", g.front.URL+"/upload", pr) // unknown length, as an h2 client without content-length
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("slow upload over HTTP/2: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("the test did not run over HTTP/2 (%s)", resp.Proto)
	}
	if resp.StatusCode != http.StatusAccepted || !strings.HasPrefix(string(body), "upstream-ok") {
		t.Fatalf("HTTP/2: the client got %d %q, want the upstream's 202", resp.StatusCode, body)
	}
	ups := g.waitUpstream(t, 1)
	if len(ups) != 1 || ups[0].len != len(sent) || ups[0].sum != sha256.Sum256(sent) {
		t.Fatalf("HTTP/2: the upstream got %+v, want the %d bytes sent", ups, len(sent))
	}
	sn := g.sniffed()
	if len(sn) != 1 || !sn[0].partial || !sn[0].truncated {
		t.Fatalf("HTTP/2: want one partial prefix, got %+v", sn)
	}
}

// HTTP/2, fast: same inspection as HTTP/1.1.
func TestFastUploadOverHTTP2(t *testing.T) {
	g := newSlowRig(t, "")
	g.front.EnableHTTP2 = true
	g.front.StartTLS()
	t.Cleanup(g.front.Close)
	body := pattern(200 * 1024)
	req, _ := http.NewRequest("POST", g.front.URL+"/upload", io.NopCloser(bytes.NewReader(body))) // unknown length
	resp, err := g.front.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("got %s %d", resp.Proto, resp.StatusCode)
	}
	ups := g.waitUpstream(t, 1)
	sn := g.sniffed()
	if len(ups) != 1 || ups[0].sum != sha256.Sum256(body) || len(sn) != 1 || len(sn[0].body) != 65536 || !sn[0].truncated || sn[0].partial {
		t.Fatalf("HTTP/2 fast upload: upstream %+v, sniff calls %d", ups, len(sn))
	}
}

// goroutinesLike counts goroutines whose stack mentions needle.
func goroutinesLike(needle string) int {
	var b bytes.Buffer
	pprof.Lookup("goroutine").WriteTo(&b, 2)
	n := 0
	for _, g := range strings.Split(b.String(), "\n\n") {
		if strings.Contains(g, needle) {
			n++
		}
	}
	return n
}

// settles waits for the goroutine count to fall back to the baseline.
func settles(t *testing.T, baseline int, what string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseline && goroutinesLike("(*bodyTee).pump") == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	var b bytes.Buffer
	pprof.Lookup("goroutine").WriteTo(&b, 1)
	t.Fatalf("%s: %d goroutines, baseline %d, %d bodyTee pumps still running\n%s", what, runtime.NumGoroutine(), baseline, goroutinesLike("(*bodyTee).pump"), b.String())
}

// A client that disconnects mid-body, before and after the wait has passed,
// leaves no goroutine behind and no request at the upstream.
func TestClientDisconnectLeaksNoGoroutine(t *testing.T) {
	setVar(t, &sniffBodyWait, 400*time.Millisecond)
	g := newSlowRig(t, "")
	addr := g.start(t)

	// Warm up: connections of the sniff client and the proxy exist before the baseline.
	warm := []uploadStep{{data: pattern(100)}}
	checkUpstreamGotIt(t, g, rawPost(addr, false, warm), concat(warm))
	http.DefaultClient.CloseIdleConnections()
	time.Sleep(200 * time.Millisecond)
	g.mu.Lock()
	g.sniffs, g.ups = nil, nil
	g.mu.Unlock()
	baseline := runtime.NumGoroutine()

	stall := func(wait time.Duration) {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(conn, "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 100000\r\n\r\n")
		conn.Write(pattern(1500))
		time.Sleep(wait)
		conn.Close() // gone mid-body
	}

	// 1. gone while the prefix is awaited
	for i := 0; i < 8; i++ {
		stall(80 * time.Millisecond)
	}
	settles(t, baseline, "disconnect during the wait")
	if n := len(g.sniffed()); n != 0 {
		t.Fatalf("%d sniff call(s) for clients that were gone before the wait ended", n)
	}

	// 2. gone after the wait: the request was forwarded and the upstream is reading
	for i := 0; i < 8; i++ {
		stall(900 * time.Millisecond)
	}
	settles(t, baseline, "disconnect after the wait")
	if n := len(g.sniffed()); n != 8 {
		t.Fatalf("%d sniff calls, want 8 (one per client that outlasted the wait)", n)
	}
}

// The wait is bounded by the client going away: the handler returns at once and
// nothing is forwarded.
func TestDisconnectEndsTheWaitAtOnce(t *testing.T) {
	setVar(t, &sniffBodyWait, 30*time.Second)
	g := newSlowRig(t, "")
	addr := g.start(t)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(conn, "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 100000\r\n\r\n")
	conn.Write(pattern(500))
	time.Sleep(100 * time.Millisecond)
	baseline := runtime.NumGoroutine()
	conn.Close()
	deadline := time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() >= baseline && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if goroutinesLike("(*bodyTee).pump") != 0 {
		t.Fatal("the pump is still running after the client left, although the wait is 30 s")
	}
	if len(g.sniffed()) != 0 || len(g.upstreamSaw()) != 0 {
		t.Fatal("a request of a client that left was sniffed or forwarded")
	}
}

func runtime_goroutines() int { return runtime.NumGoroutine() }

func settleGoroutines(t *testing.T, baseline int) {
	t.Helper()
	settles(t, baseline, "goroutines")
}
