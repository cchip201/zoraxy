package plugins

import (
	"io"
	"net/http"
	"sync"
	"sync/atomic"
)

// bodyTeeMinBuf is the first size of the capture buffer; it doubles up to the
// capture limit as bytes arrive, so a client that has sent little holds little.
const bodyTeeMinBuf = 4096

// bodyTee reads the head of a request body for a sniffer without a deadline
// on the client connection. One goroutine (the pump) reads the body into a
// bounded capture buffer; the request carries the tee as its body and replays
// the captured bytes first, then the rest of the client's body straight from
// the source. There is never more than one read outstanding on the source:
// the pump's until the buffer is full or the body ends, the consumer's after.
//
// The pump holds at most max bytes. A client that is slow only makes the pump
// wait; whoever uses the replay (the sniff call after a bounded wait, the
// upstream request without one) is never told the client was too slow.
type bodyTee struct {
	src io.ReadCloser
	max int // most bytes the pump captures

	mu       sync.Mutex
	buf      []byte // captured bytes; the pump appends, the consumer replays from off
	off      int    // replay position in buf
	err      error  // what ended the pump: io.EOF for a complete body, else the read error
	pumpDone bool
	closed   bool

	wake    chan struct{} // the pump captured something (capacity 1)
	done    chan struct{} // closed when the pump has ended
	closeCh chan struct{} // closed by Close

	// eof is set when the source answered io.EOF, to the pump or to the
	// consumer: the client's body has then been read to its end and nothing
	// of it is left on the connection. It never goes back to false.
	eof atomic.Bool
}

// newBodyTee starts reading src into a buffer of at most max bytes.
func newBodyTee(src io.ReadCloser, max int) *bodyTee {
	t := &bodyTee{
		src:     src,
		max:     max,
		wake:    make(chan struct{}, 1),
		done:    make(chan struct{}),
		closeCh: make(chan struct{}),
	}
	go t.pump()
	return t
}

func (t *bodyTee) pump() {
	var err error
	for err == nil {
		t.mu.Lock()
		if len(t.buf) >= t.max {
			t.mu.Unlock()
			break
		}
		if len(t.buf) == cap(t.buf) {
			// Only the pump grows the buffer, and it does so under the lock, so
			// the consumer never reads a buffer that is being replaced.
			size := 2 * cap(t.buf)
			if size < bodyTeeMinBuf {
				size = bodyTeeMinBuf
			}
			if size > t.max {
				size = t.max
			}
			grown := make([]byte, len(t.buf), size)
			copy(grown, t.buf)
			t.buf = grown
		}
		dst := t.buf[len(t.buf):cap(t.buf)]
		t.mu.Unlock()

		// The consumer reads t.buf only below len(t.buf); dst is above it.
		var n int
		n, err = t.src.Read(dst)

		t.mu.Lock()
		t.buf = t.buf[:len(t.buf)+n]
		if err != nil {
			t.err = err
		}
		t.mu.Unlock()
		if err == io.EOF {
			t.eof.Store(true)
		}
		select {
		case t.wake <- struct{}{}:
		default:
		}
	}
	t.mu.Lock()
	t.pumpDone = true
	closeSrc := t.closed
	t.mu.Unlock()
	close(t.done)
	if closeSrc {
		// Close came while a read was outstanding: it left the source open
		// (a Close that waits for a stalled client must not block the caller).
		t.src.Close()
	}
}

// teeState is what the pump has captured so far.
type teeState struct {
	prefix   []byte // the first bytes captured, at most the limit asked for (a copy)
	captured int    // all bytes captured so far
	ended    bool   // the pump has ended (body complete, buffer full or read error)
	err      error  // io.EOF or the read error when ended
}

// state takes a copy of the first limit captured bytes.
func (t *bodyTee) state(limit int) teeState {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := len(t.buf)
	if n > limit {
		n = limit
	}
	return teeState{
		prefix:   append([]byte(nil), t.buf[:n]...),
		captured: len(t.buf),
		ended:    t.pumpDone,
		err:      t.err,
	}
}

// Read replays the captured bytes, waits for the pump while it still reads, and
// goes to the source directly once the pump has stopped with a full buffer.
func (t *bodyTee) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			return 0, http.ErrBodyReadAfterClose
		}
		if t.off < len(t.buf) {
			n := copy(p, t.buf[t.off:])
			t.off += n
			if t.pumpDone && t.off == len(t.buf) {
				t.buf = nil // replayed in full: free it
				t.off = 0
			}
			t.mu.Unlock()
			return n, nil
		}
		if t.pumpDone {
			err := t.err
			t.mu.Unlock()
			if err != nil {
				return 0, err
			}
			// The buffer was filled and replayed: the rest is the client's.
			n, err := t.src.Read(p)
			if err == io.EOF {
				t.eof.Store(true)
			}
			return n, err
		}
		t.mu.Unlock()
		select {
		case <-t.wake:
		case <-t.done:
		case <-t.closeCh:
		}
	}
}

// sawEOF reports whether the client's body was read to its end, by the pump or
// by whoever consumes the replay. Until then bytes of it may still be on the
// connection, and a connection with unread body bytes must not be reused.
func (t *bodyTee) sawEOF() bool { return t.eof.Load() }

// Close ends the replay. The source is closed here when the pump is idle; when
// a read is outstanding the pump closes it once that read returns, so Close
// itself never waits for a stalled client.
func (t *bodyTee) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	pumping := !t.pumpDone
	close(t.closeCh)
	t.mu.Unlock()
	if pumping {
		return nil
	}
	return t.src.Close()
}
