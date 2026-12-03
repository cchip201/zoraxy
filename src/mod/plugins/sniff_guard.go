package plugins

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"time"
)

/*
	Response guard for a request body the router read a prefix of.

	net/http decides what to do with a request body that was not read when the
	response header is written (read and drop the next 256 KiB, close the
	connection, or leave it be) by looking at the type of Request.Body. The body
	tee (sniff_body.go) replaces it, so net/http no longer recognises it and
	took the wrong branch: on HTTP/1.1 keep-alive the response was held behind
	a client that stopped sending (or crawled), a connection could be reused
	with the rest of an upload still on the wire (the next request is then
	parsed out of the upload), and a goroutine could be left reading the client
	for good (review of v3.3.5-cmc4, B1 and B2).

	The guard puts that decision back in one place:

	  - On HTTP/1.x, when the response header is written and the client's body
	    has not been read to its end, "Connection: close" goes with it. The
	    connection ends after the response; net/http does not wait for the
	    rest of the upload and nothing of it is read as a request. A body that
	    was read to its end (every normal upload) keeps the connection alive.
	  - When the route is done and the body was left unread, a short grace lets
	    a client that is still sending finish what net/http reads and drops
	    (so it still sees the answer instead of a reset), the read on the
	    client is then ended with a read deadline, and the handler does not
	    return while the pump is still reading the client.
	  - The request goes back to net/http with the body it knows, so its own
	    bookkeeping at the end of the request (early close, a lingering close)
	    is the one a request without a tee has.

	The router calls GuardResponse before plugin routing and ReleaseResponse
	when the request is done. A plugin reads a body prefix only for a response
	that is guarded.
*/

// sniffExitGrace is how long a request that ends with an unread body gives
// the client to finish sending what net/http drops, and the pump to end. It
// is the most the end of such a request waits for a client.
var sniffExitGrace = time.Second

// sniffDrainMax is the most a request that ends with an unread body reads and
// drops from its client (what net/http tolerates: 256 KiB). A client that has
// more to send gets the answer and a closed connection.
const sniffDrainMax = 256 << 10

// routeGuard is the state of one guarded request. It is used by the goroutine
// that serves the request, except for the tee's own atomic state.
type routeGuard struct {
	r           *http.Request
	rw          http.ResponseWriter // the writer net/http handed to the router
	tee         *bodyTee            // set when a body prefix is read
	wroteHeader bool
	hijacked    bool
	released    bool
}

// guardedWriter is the response writer of a guarded request. It forwards
// everything; before the response header leaves it asks the guard.
type guardedWriter struct {
	http.ResponseWriter
	g *routeGuard
}

// guardedHijacker is a guardedWriter over a writer that can be hijacked, so
// the wrapper offers exactly the interfaces the real writer does.
type guardedHijacker struct{ *guardedWriter }

type guardHolder interface{ routeGuard() *routeGuard }

func (w *guardedWriter) routeGuard() *routeGuard { return w.g }

// Unwrap lets http.ResponseController reach the real writer.
func (w *guardedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *guardedWriter) WriteHeader(code int) {
	w.g.beforeHeader(code)
	w.ResponseWriter.WriteHeader(code)
}

func (w *guardedWriter) Write(b []byte) (int, error) {
	w.g.beforeHeader(http.StatusOK)
	return w.ResponseWriter.Write(b)
}

func (w *guardedWriter) WriteString(s string) (int, error) {
	w.g.beforeHeader(http.StatusOK)
	return io.WriteString(w.ResponseWriter, s)
}

func (w *guardedWriter) Flush() {
	w.g.beforeHeader(http.StatusOK)
	http.NewResponseController(w.ResponseWriter).Flush()
}

func (w guardedHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		w.g.hijacked = true
	}
	return conn, rw, err
}

// guardOf returns the guard of a response writer, or nil when it has none.
func guardOf(w http.ResponseWriter) *routeGuard {
	if h, ok := w.(guardHolder); ok {
		return h.routeGuard()
	}
	return nil
}

// GuardResponse returns the response writer the router must use from here on
// when a plugin of these tags reads a prefix of this request's body; otherwise
// it returns w, and nothing is wrapped or read. Pair it with ReleaseResponse.
func (m *Manager) GuardResponse(w http.ResponseWriter, r *http.Request, tags []string) http.ResponseWriter {
	if len(tags) == 0 || !requestHasBody(r) || !m.readsBodyFor(tags) {
		return w
	}
	g := &routeGuard{r: r, rw: w}
	gw := &guardedWriter{ResponseWriter: w, g: g}
	if _, ok := w.(http.Hijacker); ok {
		return guardedHijacker{gw}
	}
	return gw
}

// readsBodyFor reports whether an enabled dynamic capture plugin of these tags asks for a body prefix.
func (m *Manager) readsBodyFor(tags []string) bool {
	m.tagPluginListMutex.RLock()
	defer m.tagPluginListMutex.RUnlock()
	for _, tag := range tags {
		for _, p := range m.tagPluginList[tag] {
			if p.Enabled && p.AcceptDynamicRoute() && sniffBodyLimit(p.Spec.DynamicCaptureSniffBodyKB) > 0 {
				return true
			}
		}
	}
	return false
}

// ReleaseResponse ends the guard of a request; call it when the router is done
// with the request, whatever the outcome. It does nothing for a writer that is
// not guarded.
func ReleaseResponse(w http.ResponseWriter) {
	if g := guardOf(w); g != nil {
		g.release()
	}
}

// attach records the tee that now stands in for the request body.
func (g *routeGuard) attach(t *bodyTee) {
	g.tee = t
	// The tee reads the body while the response is written, which is what
	// full duplex means to net/http; the handler never waits on the client
	// for the sake of the response. Not every writer supports it: not needed there.
	http.NewResponseController(g.rw).EnableFullDuplex()
}

// beforeHeader runs when the first final response header is about to be written.
func (g *routeGuard) beforeHeader(code int) {
	if g.wroteHeader {
		return
	}
	if code < 200 && code != http.StatusSwitchingProtocols {
		return // an informational header; the final one is still to come
	}
	g.wroteHeader = true
	if code == http.StatusSwitchingProtocols {
		return
	}
	g.closeIfBodyLeft()
}

// closeIfBodyLeft asks for the connection to be closed after this response
// when the client's body has not been read to its end. Only HTTP/1.x has a
// connection to close: a stream of HTTP/2 or HTTP/3 is reset by its server.
func (g *routeGuard) closeIfBodyLeft() {
	if g.tee == nil || g.r.ProtoMajor != 1 || g.tee.sawEOF() {
		return
	}
	g.rw.Header().Set("Connection", "close")
}

// release ends the guard. See the comment at the top of the file.
func (g *routeGuard) release() {
	if g.released {
		return
	}
	g.released = true
	t := g.tee
	if t == nil {
		return
	}
	// Hand net/http the body it knows (a body somebody else set is left alone).
	if b, ok := g.r.Body.(*bodyTee); ok && b == t {
		g.r.Body = t.src
	}
	if g.hijacked || t.sawEOF() {
		return // the connection is not ours any more, or nothing of the body is left on it
	}

	// The body was left unread: this connection ends with the response.
	if !g.wroteHeader {
		g.closeIfBodyLeft() // the header net/http writes when the handler returns
	}
	rc := http.NewResponseController(g.rw)
	grace := sniffExitGrace
	deadline := time.Now().Add(grace)
	if g.r.ProtoMajor != 1 {
		// A stream has nothing to drain for the client's sake: end it now.
		grace, deadline = 0, time.Unix(1, 0)
	}
	if err := rc.SetReadDeadline(deadline); err != nil {
		// A writer that cannot: the source of a stream can be closed from here
		// and that ends the pump's read. (A source that waits for its lock to
		// close must not be closed on this goroutine.)
		go t.src.Close()
	}
	if g.wroteHeader {
		rc.Flush() // the client has its answer while the rest of its upload is dealt with
	}
	// Never leave while the pump still reads the client.
	timer := time.NewTimer(grace + 2*time.Second)
	defer timer.Stop()
	select {
	case <-t.done:
	case <-timer.C:
		return
	}

	// Read and drop what the client still sends, as net/http does before it
	// ends a connection (up to 256 KiB), so that the client sees its answer
	// instead of a reset. net/http would do it before the answer, where it
	// waits on the client; and when it is left to the end of the request the
	// transport may still be reading the body, which makes net/http abort that
	// read (it takes it for its own background read) and the transport's close
	// of the body then fails on the aborted connection with the data unread.
	// The read deadline set above bounds it.
	if g.r.ProtoMajor == 1 {
		io.CopyN(io.Discard, t.src, sniffDrainMax)
	}
}
