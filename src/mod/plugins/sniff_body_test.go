package plugins

import (
	"bytes"
	"errors"
	"io"
	"math/rand"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"
)

// exclusiveSource is a request body that fails the test when two reads overlap
// (one outstanding read on the client connection, never two) and counts closes.
type exclusiveSource struct {
	t      *testing.T
	r      io.Reader
	busy   atomic.Int32
	closes atomic.Int32
	reads  atomic.Int64
}

func (e *exclusiveSource) Read(p []byte) (int, error) {
	if e.busy.Add(1) != 1 {
		e.t.Error("two reads outstanding on the body at once")
	}
	defer e.busy.Add(-1)
	n, err := e.r.Read(p)
	e.reads.Add(int64(n))
	return n, err
}
func (e *exclusiveSource) Close() error { e.closes.Add(1); return nil }

func newExclusive(t *testing.T, r io.Reader) *exclusiveSource { return &exclusiveSource{t: t, r: r} }

// Whatever the sizes and however the source delivers, the consumer gets every
// byte, in order, once; the pump holds at most max bytes.
func TestBodyTeeReplaysEveryByteInOrder(t *testing.T) {
	wrap := map[string]func(io.Reader) io.Reader{
		"plain":    func(r io.Reader) io.Reader { return r },
		"onebyte":  iotest.OneByteReader,
		"half":     iotest.HalfReader,
		"dataerr":  iotest.DataErrReader,
		"timeout0": func(r io.Reader) io.Reader { return iotest.TimeoutReader(r) }, // not used for ordering: skipped below
	}
	delete(wrap, "timeout0")
	for name, w := range wrap {
		for _, size := range []int{1, 2, 4095, 4096, 4097, 65535, 65536, 65537, 70000, 200000} {
			for _, max := range []int{1, 100, 4096, 65537} {
				data := pattern(size)
				src := newExclusive(t, w(bytes.NewReader(data)))
				tee := newBodyTee(src, max)
				var got []byte
				rng := rand.New(rand.NewSource(int64(size*31 + max)))
				buf := make([]byte, 1+rng.Intn(9000))
				for {
					n, err := tee.Read(buf[:1+rng.Intn(len(buf))])
					got = append(got, buf[:n]...)
					if err == io.EOF {
						break
					}
					if err != nil {
						t.Fatalf("%s size=%d max=%d: %v", name, size, max, err)
					}
				}
				if !bytes.Equal(got, data) {
					t.Fatalf("%s size=%d max=%d: replay differs (%d of %d bytes)", name, size, max, len(got), size)
				}
				st := tee.state(1 << 30)
				if st.captured > max {
					t.Fatalf("%s size=%d max=%d: the pump captured %d bytes", name, size, max, st.captured)
				}
				tee.Close()
			}
		}
	}
}

type boom struct{}

func (boom) Error() string { return "boom" }

// A failing body: the bytes first, then the same error.
func TestBodyTeeReplaysTheErrorAfterTheBytes(t *testing.T) {
	data := pattern(3000)
	src := newExclusive(t, io.MultiReader(bytes.NewReader(data), iotest.ErrReader(boom{})))
	tee := newBodyTee(src, 65537)
	<-tee.done
	st := tee.state(100)
	if !st.ended || !errors.As(st.err, new(boom)) || len(st.prefix) != 100 || st.captured != 3000 {
		t.Fatalf("state: %+v", st)
	}
	got, err := io.ReadAll(tee)
	if !errors.As(err, new(boom)) || !bytes.Equal(got, data) {
		t.Fatalf("read %d bytes, err %v", len(got), err)
	}
}

// Once the capture buffer is full and replayed, the rest comes straight from
// the client, and the buffer is freed.
func TestBodyTeeStreamsTheRestAfterTheBuffer(t *testing.T) {
	data := pattern(100000)
	src := newExclusive(t, bytes.NewReader(data))
	tee := newBodyTee(src, 8192)
	<-tee.done
	if st := tee.state(10); st.captured != 8192 || st.err != nil {
		t.Fatalf("pump captured %d (err %v), want exactly 8192 and no error", st.captured, st.err)
	}
	if src.reads.Load() != 8192 {
		t.Fatalf("the pump read %d bytes from the client, the capture limit is 8192", src.reads.Load())
	}
	got, err := io.ReadAll(tee)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read %d of %d bytes, err %v", len(got), len(data), err)
	}
	tee.mu.Lock()
	freed := tee.buf == nil
	tee.mu.Unlock()
	if !freed {
		t.Fatal("the capture buffer was kept after it was replayed")
	}
}

// A client that has sent little holds little: the buffer grows with the bytes.
func TestBodyTeeBufferGrowsWithWhatArrives(t *testing.T) {
	pr, pw := io.Pipe()
	tee := newBodyTee(pr, 65537)
	pw.Write(pattern(10))
	deadline := time.Now().Add(2 * time.Second)
	for tee.state(0).captured < 10 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	tee.mu.Lock()
	c := cap(tee.buf)
	tee.mu.Unlock()
	if c != bodyTeeMinBuf {
		t.Fatalf("10 bytes arrived and the buffer holds %d, want %d", c, bodyTeeMinBuf)
	}
	pw.Close()
	<-tee.done
}

// Close while a read is outstanding on a stalled client returns at once, and
// the source is closed when that read ends; no goroutine stays.
func TestBodyTeeCloseDoesNotWaitForAStalledRead(t *testing.T) {
	before := runtime_goroutines()
	pr, pw := io.Pipe()
	src := &closeCounting{ReadCloser: pr}
	tee := newBodyTee(src, 65537)
	pw.Write(pattern(10))
	time.Sleep(50 * time.Millisecond) // the pump is now blocked in a read

	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); tee.Close() }()
	waited := make(chan struct{})
	go func() { wg.Wait(); close(waited) }()
	select {
	case <-waited:
	case <-time.After(time.Second):
		t.Fatal("Close waited for the stalled read")
	}
	if _, err := tee.Read(make([]byte, 10)); !errors.Is(err, http.ErrBodyReadAfterClose) {
		t.Fatalf("Read after Close: %v", err)
	}
	pw.Close() // the client goes away: the outstanding read returns
	select {
	case <-tee.done:
	case <-time.After(2 * time.Second):
		t.Fatal("the pump did not end")
	}
	deadline := time.Now().Add(2 * time.Second)
	for src.closes.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if src.closes.Load() != 1 {
		t.Fatalf("source closed %d times, want once", src.closes.Load())
	}
	settleGoroutines(t, before)
}

type closeCounting struct {
	io.ReadCloser
	closes atomic.Int32
}

func (c *closeCounting) Close() error { c.closes.Add(1); return c.ReadCloser.Close() }

// Close of an idle tee closes the source once; a second Close is harmless.
func TestBodyTeeCloseClosesTheSourceOnce(t *testing.T) {
	src := newExclusive(t, bytes.NewReader(pattern(500)))
	tee := newBodyTee(src, 65537)
	<-tee.done
	tee.Close()
	tee.Close()
	if src.closes.Load() != 1 {
		t.Fatalf("source closed %d times", src.closes.Load())
	}
}

// A reader blocked for the next byte is woken by Close and by new data.
func TestBodyTeeReadWaitsForTheClient(t *testing.T) {
	pr, pw := io.Pipe()
	tee := newBodyTee(pr, 65537)
	type res struct {
		n   int
		err error
	}
	got := make(chan res, 1)
	go func() {
		b := make([]byte, 100)
		n, err := tee.Read(b)
		got <- res{n, err}
	}()
	select {
	case <-got:
		t.Fatal("Read returned before any byte arrived")
	case <-time.After(150 * time.Millisecond):
	}
	pw.Write([]byte("hello"))
	select {
	case r := <-got:
		if r.n != 5 || r.err != nil {
			t.Fatalf("got %+v", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read did not wake for new data")
	}
	go func() {
		b := make([]byte, 100)
		n, err := tee.Read(b)
		got <- res{n, err}
	}()
	time.Sleep(50 * time.Millisecond)
	tee.Close()
	select {
	case r := <-got:
		if !errors.Is(r.err, http.ErrBodyReadAfterClose) {
			t.Fatalf("got %+v", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read did not wake for Close")
	}
	pw.Close()
}
