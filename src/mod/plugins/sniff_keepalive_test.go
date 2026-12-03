package plugins

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"imuslab.com/zoraxy/mod/dynamicproxy/dpcore"
	"imuslab.com/zoraxy/mod/plugins/zoraxy_plugin"
)

// Backlog 2489.32 (agy's review of v3.3.5-cmc4, B1 and B2): the body tee
// must never make an HTTP/1.1 keep-alive connection hang, leak or desync.
//
// net/http decides what to do with an unread request body when the response
// header is written, by looking at the type of Request.Body. With a tee in its
// place it no longer sees the body it owns. The rig below is the same real
// server and real dpcore proxy as sniff_slow_test.go, but the client speaks
// HTTP/1.1 keep-alive (no "Connection: close"), the upstream answers early,
// is refused, or reads nothing, and the client stalls or sends fast and large.
//
// Every scenario also runs with the body sniff off (limit 0): that is what
// cmc2 does with a body (nothing is wrapped), the baseline "not worse than".

// kaRig is a front (guard, sniff, proxy) in front of an upstream of a chosen kind.
type kaRig struct {
	plugin *Plugin
	front  *httptest.Server
	mu     sync.Mutex
	paths  []string // request paths the upstream saw
	sniffs []string // request paths the sniff endpoint saw
	closeU func()
}

type kaUpstream int

const (
	kaEarly   kaUpstream = iota // answers with the given status at once, reads no body, closes
	kaRefused                   // nothing listens: connection refused
)

// newKARig builds the rig. limitKB is the body prefix the plugin declares (0:
// the body is not touched, as in cmc2). denyIf makes the sniff plugin answer 286.
func newKARig(t *testing.T, kind kaUpstream, status int, limitKB int, denyIf string) *kaRig {
	t.Helper()
	g := &kaRig{}
	var upAddr string
	switch kind {
	case kaEarly:
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		upAddr = ln.Addr().String()
		g.closeU = func() { ln.Close() }
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					br := bufio.NewReader(c)
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					g.mu.Lock()
					g.paths = append(g.paths, req.URL.Path)
					g.mu.Unlock()
					head := fmt.Sprintf("HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Length: 0\r\n", status, http.StatusText(status))
					if status/100 == 3 {
						head += "Location: /elsewhere\r\n"
					}
					io.WriteString(c, head+"\r\n")
					// A lingering close, as nginx and Go do: tell the peer we are done,
					// swallow what it still sends for a moment, then close.
					if tc, ok := c.(*net.TCPConn); ok {
						tc.CloseWrite()
					}
					c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
					io.Copy(io.Discard, br)
				}(c)
			}
		}()
	case kaRefused:
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		upAddr = ln.Addr().String()
		ln.Close() // nothing listens any more
		g.closeU = func() {}
	}
	t.Cleanup(func() { g.closeU() })
	upURL, _ := url.Parse("http://" + upAddr)

	p, _, stop := startSniffPlugin(t, func(w http.ResponseWriter, r *http.Request) {
		got := decodeSniff(t, r)
		g.mu.Lock()
		g.sniffs = append(g.sniffs, got.RequestURI)
		g.mu.Unlock()
		if denyIf != "" && bytes.Contains(got.Body, []byte(denyIf)) {
			w.WriteHeader(int(zoraxy_plugin.ControlStatusCode_DENY))
			return
		}
		w.WriteHeader(http.StatusNotImplemented)
	})
	t.Cleanup(stop)
	p.Spec.DynamicCaptureSniffBodyKB = limitKB
	g.plugin = p

	core := dpcore.NewDynamicProxyCore(upURL, "", &dpcore.DpcoreOptions{})
	g.front = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w, done := guardFront(p, w, r) // Zoraxy's router guards the response before plugin routing
		defer done()
		if handled, _ := p.HandleDynamicRoute(w, r, "203.0.113.5"); handled {
			return
		}
		if _, err := core.ServeHTTP(w, r, &dpcore.ResponseRewriteRuleSet{UseTLS: false, OriginalHost: r.Host, ProxyDomain: upURL.Host}); err != nil {
			// what Zoraxy's host handler does with a proxy error (serveProxyRequestError)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(521)
			w.Write([]byte("521 origin unreachable"))
		}
	}))
	return g
}

func (g *kaRig) start(t *testing.T) string {
	g.front.Start()
	t.Cleanup(g.front.Close)
	return g.front.Listener.Addr().String()
}

func (g *kaRig) upstreamPaths() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.paths...)
}

func (g *kaRig) sniffedPaths() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.sniffs...)
}

// verdict ends a test with a failure, except for the cmc2 baseline (limit 0:
// the body is not touched, as cmc2 leaves it) where the stock net/http behaviour
// is only recorded: a plain Go server holds a response behind a client that
// stopped mid-body while the transport still reads that body.
func verdict(t *testing.T, limit int, baselineHolds bool, format string, args ...any) {
	t.Helper()
	if limit == 0 && !baselineHolds {
		t.Skipf("cmc2 baseline (stock net/http, nothing of ours in the path): "+format, args...)
	}
	t.Fatalf(format, args...)
}

func fdCount() int {
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(ents)
}

// settlesFDs waits for the open descriptors to fall back to the baseline.
func settlesFDs(t *testing.T, baseline int, what string) {
	t.Helper()
	if baseline < 0 {
		return
	}
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		http.DefaultClient.CloseIdleConnections()
		if fdCount() <= baseline+2 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s: %d open descriptors, baseline %d: a connection is held after the request ended", what, fdCount(), baseline)
}

func kaHead(method, path string, chunked bool, length int) string {
	h := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/octet-stream\r\n", method, path)
	if chunked {
		return h + "Transfer-Encoding: chunked\r\n\r\n"
	}
	return h + fmt.Sprintf("Content-Length: %d\r\n\r\n", length)
}

func kaChunk(b []byte) []byte {
	return append([]byte(fmt.Sprintf("%x\r\n", len(b))), append(append([]byte(nil), b...), '\r', '\n')...)
}

// readStatus reads one response within the time given.
func readStatus(conn net.Conn, br *bufio.Reader, within time.Duration) (*http.Response, time.Duration, error) {
	start := time.Now()
	conn.SetReadDeadline(start.Add(within))
	resp, err := http.ReadResponse(br, nil)
	return resp, time.Since(start), err
}

// connClosesWithin reports whether the server closes the connection (EOF or
// reset) within the time given, with whatever it still sends discarded.
func connClosesWithin(conn net.Conn, br *bufio.Reader, within time.Duration) bool {
	conn.SetReadDeadline(time.Now().Add(within))
	_, err := io.Copy(io.Discard, br)
	if err == nil {
		return true // EOF
	}
	ne, isNet := err.(net.Error)
	return !(isNet && ne.Timeout()) // a reset counts as closed; only a timeout is "still open"
}

// 1. The early answer of the upstream reaches a client that has stopped sending
// (agy B1b): HTTP/1.1 keep-alive, Content-Length and chunked, four statuses.
// The answer comes after the wait for the prefix (the upload is held that long)
// and never needs the rest of the body; the connection is closed after it.
func TestEarlyAnswerReachesAStalledClient(t *testing.T) {
	setVar(t, &sniffBodyWait, 300*time.Millisecond)
	for _, status := range []int{401, 404, 413, 302} {
		for _, chunked := range []bool{false, true} {
			for _, limit := range []int{64, 0} {
				name := fmt.Sprintf("%d/chunked=%v/sniffKB=%d", status, chunked, limit)
				t.Run(name, func(t *testing.T) {
					g := newKARig(t, kaEarly, status, limit, "")
					addr := g.start(t)
					warm(t, addr)
					fds, gor := fdCount(), runtime_goroutines()

					conn, err := net.Dial("tcp", addr)
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					br := bufio.NewReader(conn)
					io.WriteString(conn, kaHead("POST", "/upload", chunked, 500000))
					first := pattern(4096)
					if chunked {
						conn.Write(kaChunk(first))
					} else {
						conn.Write(first)
					}
					// ... and now the client sends nothing more.
					within := 300*time.Millisecond + 3*time.Second
					if limit == 0 {
						within = 1500 * time.Millisecond // cmc2 answers within a second or not at all
					}
					resp, took, err := readStatus(conn, br, within)
					if err != nil {
						verdict(t, limit, false, "no answer after %v: the response is held behind the stalled upload (%v)", took, err)
					}
					io.Copy(io.Discard, resp.Body)
					if resp.StatusCode != status {
						t.Fatalf("the client got %d, want the upstream's %d", resp.StatusCode, status)
					}
					if took > 300*time.Millisecond+2500*time.Millisecond {
						t.Fatalf("answered after %v", took)
					}
					if !resp.Close {
						verdict(t, limit, false, "the answer to an upload left unread must close the connection (Connection: close), got keep-alive")
					}
					if !connClosesWithin(conn, br, 5*time.Second) {
						verdict(t, limit, false, "the server answered but kept the connection open: its goroutine is stuck on the stalled body")
					}
					conn.Close()
					settles(t, gor, "after the early answer")
					settlesFDs(t, fds, "after the early answer")
				})
			}
		}
	}
}

// 1b. A client that is slow but alive (agy B1b, the real regression against
// cmc2): the upstream answers early and the client goes on uploading a few KiB
// a second. cmc2 answers at once (what is left is "too big" to read); with the
// tee in the body's place net/http reads the next 256 KiB of the upload first.
func TestEarlyAnswerReachesASlowClient(t *testing.T) {
	setVar(t, &sniffBodyWait, 300*time.Millisecond)
	for _, status := range []int{401, 413} {
		for _, limit := range []int{64, 0} {
			t.Run(fmt.Sprintf("%d/sniffKB=%d", status, limit), func(t *testing.T) {
				g := newKARig(t, kaEarly, status, limit, "")
				addr := g.start(t)
				warm(t, addr)
				fds, gor := fdCount(), runtime_goroutines()

				conn, err := net.Dial("tcp", addr)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				br := bufio.NewReader(conn)
				io.WriteString(conn, kaHead("POST", "/upload", false, 500000))
				stop := make(chan struct{})
				var wg sync.WaitGroup
				wg.Add(1)
				go func() { // 1 KiB every 50 ms: about 20 KiB/s, alive
					defer wg.Done()
					for i := 0; i < 400; i++ {
						select {
						case <-stop:
							return
						case <-time.After(50 * time.Millisecond):
						}
						if _, err := conn.Write(pattern(1024)); err != nil {
							return
						}
					}
				}()
				resp, took, err := readStatus(conn, br, 300*time.Millisecond+3*time.Second)
				if err != nil {
					close(stop)
					wg.Wait()
					t.Fatalf("no answer after %v: the response waits for the next 256 KiB of a client that sends 20 KiB/s (%v)", took, err)
				}
				io.Copy(io.Discard, resp.Body)
				if resp.StatusCode != status {
					t.Fatalf("the client got %d, want %d", resp.StatusCode, status)
				}
				close(stop)
				wg.Wait()
				conn.Close()
				settles(t, gor, "after the early answer to a slow client")
				settlesFDs(t, fds, "after the early answer to a slow client")
			})
		}
	}
}

// warm sends one small request so connections and pools exist before a baseline.
func warm(t *testing.T, addr string) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(conn, "GET /warm HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	io.Copy(io.Discard, conn)
	conn.Close()
	time.Sleep(100 * time.Millisecond)
}

// 2. The upstream is down (agy B1a): the 521 page is delivered to the stalled
// client and the connection ends, no goroutine or descriptor stays behind.
func TestUpstreamRefusedIsAnsweredToAStalledClient(t *testing.T) {
	setVar(t, &sniffBodyWait, 300*time.Millisecond)
	for _, chunked := range []bool{false, true} {
		for _, limit := range []int{64, 0} {
			t.Run(fmt.Sprintf("chunked=%v/sniffKB=%d", chunked, limit), func(t *testing.T) {
				g := newKARig(t, kaRefused, 0, limit, "")
				addr := g.start(t)
				warm(t, addr)
				fds, gor := fdCount(), runtime_goroutines()

				conn, err := net.Dial("tcp", addr)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				br := bufio.NewReader(conn)
				io.WriteString(conn, kaHead("POST", "/upload", chunked, 500000))
				first := pattern(4096)
				if chunked {
					conn.Write(kaChunk(first))
				} else {
					conn.Write(first)
				}
				within := 300*time.Millisecond + 3*time.Second
				if limit == 0 {
					within = 1500 * time.Millisecond
				}
				resp, took, err := readStatus(conn, br, within)
				if err != nil {
					// cmc2 answers a Content-Length upload at once (the body is "too big" to
					// discard); a chunked one it holds, in the transport's body close.
					verdict(t, limit, !chunked, "no 521 after %v: the error page is held behind the stalled upload (%v)", took, err)
				}
				io.Copy(io.Discard, resp.Body)
				if resp.StatusCode != 521 {
					t.Fatalf("the client got %d, want 521", resp.StatusCode)
				}
				if !connClosesWithin(conn, br, 5*time.Second) {
					verdict(t, limit, !chunked, "the 521 was written but the connection stays open on the stalled body")
				}
				conn.Close()
				settles(t, gor, "after the 521")
				settlesFDs(t, fds, "after the 521")
			})
		}
	}
}

// 3. Block mode (agy B1c): stalled attack uploads are refused 403 and do not
// pin sniff slots or goroutines.
func TestBlockModeDenyOfStalledAttacksFreesEverything(t *testing.T) {
	enableDeny(t)
	setVar(t, &sniffBodyWait, 300*time.Millisecond)
	setVar(t, &sniffMaxConcurrent, 4)
	g := newKARig(t, kaEarly, 200, 64, "' OR 1=1")
	addr := g.start(t)
	warm(t, addr)
	fds, gor := fdCount(), runtime_goroutines()

	const n = 8 // more than the 4 sniff slots; started 60 ms apart, so no more than a couple end their wait (and call the plugin) together
	type outcome struct {
		status int
		took   time.Duration
		err    error
		closed bool
	}
	out := make(chan outcome, n)
	var conns []net.Conn
	var cmu sync.Mutex
	closeAll := func() {
		cmu.Lock()
		for _, c := range conns {
			c.Close()
		}
		cmu.Unlock()
	}
	t.Cleanup(closeAll) // registered after the rig: runs before its server closes, so a hung handler cannot hold the test
	for i := 0; i < n; i++ {
		time.Sleep(60 * time.Millisecond)
		go func() {
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				out <- outcome{err: err}
				return
			}
			cmu.Lock()
			conns = append(conns, conn)
			cmu.Unlock()
			br := bufio.NewReader(conn)
			io.WriteString(conn, kaHead("POST", "/login", false, 1000000))
			io.WriteString(conn, "user=admin' OR 1=1--") // the attack is in the first bytes; the rest never comes
			resp, took, err := readStatus(conn, br, 300*time.Millisecond+4*time.Second)
			if err != nil {
				out <- outcome{err: err, took: took}
				return
			}
			io.Copy(io.Discard, resp.Body)
			out <- outcome{status: resp.StatusCode, took: took, closed: connClosesWithin(conn, br, 5*time.Second)}
		}()
	}
	for i := 0; i < n; i++ {
		o := <-out
		if o.err != nil {
			t.Fatalf("a stalled attack upload got no answer after %v: its 403 is held behind the body (%v)", o.took, o.err)
		}
		if o.status != http.StatusForbidden {
			t.Fatalf("attack upload: got %d, want 403", o.status)
		}
		if !o.closed {
			t.Fatal("403 delivered but the connection stays open on the stalled body")
		}
	}
	for _, p := range g.upstreamPaths() {
		if p == "/login" {
			t.Fatalf("the upstream saw a refused attack: %v", g.upstreamPaths())
		}
	}
	if v := g.plugin.sniffInflight.Load(); v != 0 {
		t.Fatalf("%d sniff slot(s) still held after every answer", v)
	}
	closeAll()
	settles(t, gor, "after the denied attacks")
	settlesFDs(t, fds, "after the denied attacks")
}

// 4. Stalled uploads waiting for their prefix do not take the sniff slots a
// normal request needs (agy N1): with all slots' worth of stalled posts waiting,
// a small request is still sniffed at once.
func TestStalledUploadsDoNotPinTheSniffSlots(t *testing.T) {
	setVar(t, &sniffBodyWait, 1500*time.Millisecond)
	setVar(t, &sniffMaxConcurrent, 4)
	g := newKARig(t, kaEarly, 200, 64, "")
	addr := g.start(t)
	warm(t, addr)

	var conns []net.Conn
	for i := 0; i < 6; i++ { // more than the 4 slots, all waiting for a prefix that never comes
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
		io.WriteString(conn, kaHead("POST", fmt.Sprintf("/stalled%d", i), false, 1000000))
		conn.Write(pattern(100))
	}
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	time.Sleep(300 * time.Millisecond) // all of them are inside their wait now

	// A small, complete request must still be sniffed, without waiting.
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	body := "a=1"
	io.WriteString(conn, fmt.Sprintf("POST /small HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
	resp, _, err := readStatus(conn, br, 3*time.Second)
	if err != nil {
		t.Fatalf("the small request got no answer: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	found := false
	for _, p := range g.sniffedPaths() {
		if p == "/small" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the small request was passed on unsniffed: stalled uploads hold the sniff slots during their wait (sniffed: %v)", g.sniffedPaths())
	}
}

// 5. A fast large upload that the upstream answers early (agy B2): the rest of
// the upload on the wire must never be read as the next request. The client
// sends the whole upload and then a second, valid request on the same
// connection. Either the connection is closed after the first answer, or the
// second request is answered by the upstream; a 400 for garbage is the desync.
func TestEarlyAnswerToAFastUploadDoesNotDesyncTheConnection(t *testing.T) {
	setVar(t, &sniffBodyWait, 2*time.Second)
	for _, status := range []int{401, 413} {
		for _, limit := range []int{64, 0} {
			t.Run(fmt.Sprintf("%d/sniffKB=%d", status, limit), func(t *testing.T) {
				desyncs := 0
				const rounds = 12 // the race is between the tee's Close and the response header
				for round := 0; round < rounds; round++ {
					g := newKARig(t, kaEarly, status, limit, "")
					addr := g.start(t)
					conn, err := net.Dial("tcp", addr)
					if err != nil {
						t.Fatal(err)
					}
					br := bufio.NewReader(conn)
					const size = 600000 // more than the prefix and more than net/http's 256 KiB tolerance
					io.WriteString(conn, kaHead("POST", "/upload", false, size))
					// The body is full of requests, so whatever offset the server stops
					// reading at, what follows looks like a request to a desynced parser.
					unit := []byte("GET /smuggled HTTP/1.1\r\nHost: example.com\r\nX-Pad: " + strings.Repeat("p", 1000) + "\r\n\r\n")
					body := bytes.Repeat(unit, size/len(unit)+1)[:size]
					go func() { // the write may be cut by the server closing: not an error here
						conn.Write(body)
						io.WriteString(conn, "GET /second HTTP/1.1\r\nHost: example.com\r\n\r\n")
					}()
					resp, _, err := readStatus(conn, br, 6*time.Second)
					if err != nil {
						t.Fatalf("round %d: no first answer: %v", round, err)
					}
					io.Copy(io.Discard, resp.Body)
					if resp.StatusCode != status {
						t.Fatalf("round %d: first answer %d, want %d", round, resp.StatusCode, status)
					}
					// What comes next on this connection?
					conn.SetReadDeadline(time.Now().Add(2 * time.Second))
					next, err := http.ReadResponse(br, nil)
					if err == nil {
						io.Copy(io.Discard, next.Body)
						if next.StatusCode == http.StatusBadRequest || bytes.Contains([]byte(fmt.Sprint(g.upstreamPaths())), []byte("smuggled")) {
							desyncs++
							t.Logf("round %d: a second response on the connection: %s (the request the server read out of the upload; upstream saw %v)", round, next.Status, g.upstreamPaths())
						}
					}
					conn.Close()
					g.front.Close()
					for _, p := range g.upstreamPaths() {
						if p != "/upload" && p != "/second" {
							desyncs++
							t.Logf("round %d: the upstream saw %q", round, p)
						}
					}
				}
				if desyncs > 0 {
					t.Fatalf("%d of %d rounds: the unread rest of the upload was parsed as the next request on the keep-alive connection", desyncs, rounds)
				}
			})
		}
	}
}

// 5b. A small upload that was sent in full and answered early: the answer is
// seen and the connection ends with a plain close, not a reset that could wipe
// the answer (net/http reads and drops what the client sent, within its grace).
func TestEarlyAnswerToASmallFastUploadEndsWithAPlainClose(t *testing.T) {
	setVar(t, &sniffBodyWait, 2*time.Second)
	for _, status := range []int{401, 413} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			g := newKARig(t, kaEarly, status, 64, "")
			addr := g.start(t)
			for round := 0; round < 25; round++ {
				conn, err := net.Dial("tcp", addr)
				if err != nil {
					t.Fatal(err)
				}
				br := bufio.NewReader(conn)
				const size = 150 * 1024 // more than the prefix, less than net/http's tolerance
				io.WriteString(conn, kaHead("POST", "/upload", false, size))
				conn.Write(pattern(size))
				resp, _, err := readStatus(conn, br, 6*time.Second)
				if err != nil {
					t.Fatalf("round %d: the answer was lost: %v", round, err)
				}
				io.Copy(io.Discard, resp.Body)
				if resp.StatusCode != status {
					t.Fatalf("round %d: got %d, want %d", round, resp.StatusCode, status)
				}
				if !resp.Close {
					// The upload was read to its end before the answer left: keep-alive is right.
					conn.Close()
					continue
				}
				conn.SetReadDeadline(time.Now().Add(4 * time.Second))
				if _, err := io.Copy(io.Discard, br); err != nil {
					t.Fatalf("round %d: the connection did not end with a plain close: %v", round, err)
				}
				conn.Close()
			}
		})
	}
}

// 6. The fix must not cost keep-alive where the body was read to its end: a
// normal upload (the upstream reads it all) leaves the connection reusable.
func TestNormalUploadKeepsTheConnectionAlive(t *testing.T) {
	for _, limit := range []int{64, 0} {
		t.Run(fmt.Sprintf("sniffKB=%d", limit), func(t *testing.T) {
			g := newSlowRig(t, "")
			g.plugin.Spec.DynamicCaptureSniffBodyKB = limit
			addr := g.start(t)
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			br := bufio.NewReader(conn)
			for i, size := range []int{3000, 200 * 1024, 10} {
				io.WriteString(conn, kaHead("POST", fmt.Sprintf("/upload%d", i), false, size))
				conn.Write(pattern(size))
				resp, _, err := readStatus(conn, br, 5*time.Second)
				if err != nil {
					t.Fatalf("request %d on the connection: %v", i, err)
				}
				io.Copy(io.Discard, resp.Body)
				if resp.StatusCode != http.StatusAccepted || resp.Close {
					t.Fatalf("request %d: status %d, close=%v: a fully read upload must keep the connection alive", i, resp.StatusCode, resp.Close)
				}
			}
		})
	}
}
