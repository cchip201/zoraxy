package plugins

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"imuslab.com/zoraxy/mod/dynamicproxy/dpcore"
	"imuslab.com/zoraxy/mod/plugins/zoraxy_plugin"
)

// StartDynamicForwardRouter create and start a dynamic forward router for
// this plugin
func (p *Plugin) StartDynamicForwardRouter() error {
	// Create a new dpcore object to forward the traffic to the plugin
	targetURL, err := url.Parse("http://127.0.0.1:" + strconv.Itoa(p.AssignedPort) + p.Spec.DynamicCaptureIngress)
	if err != nil {
		fmt.Println("Failed to parse target URL: "+targetURL.String(), err)
		return err
	}
	thisRouter := dpcore.NewDynamicProxyCore(targetURL, "", &dpcore.DpcoreOptions{})
	p.dynamicRouteProxy = thisRouter
	return nil
}

// StopDynamicForwardRouter stops the dynamic forward router for this plugin
func (p *Plugin) StopDynamicForwardRouter() {
	if p.dynamicRouteProxy != nil {
		p.dynamicRouteProxy = nil
	}
}

// AcceptDynamicRoute returns whether this plugin accepts dynamic route
func (p *Plugin) AcceptDynamicRoute() bool {
	return p.Spec.DynamicCaptureSniff != "" && p.Spec.DynamicCaptureIngress != ""
}

// Denial is a request a dynamic capture sniffer rejected (286). Zoraxy has
// already answered the client; the router only records it in the log.
type Denial struct {
	Status int
	Plugin string // ID of the plugin that denied the request, as a short token
	Reason string // short token from X-Zoraxy-Deny-Reason, may be empty
}

// maxDenyReasonLen caps the plugin-chosen reason that ends up in the access log.
const maxDenyReasonLen = 64

// sanitizeDenyReason turns the plugin's reason into a short single-line token:
// letters, digits, '.', '_' and '-' are kept, every other run becomes one '-'.
func sanitizeDenyReason(reason string) string {
	var b strings.Builder
	dash := false
	for _, c := range reason {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
		if ok {
			b.WriteRune(c)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
		if b.Len() >= maxDenyReasonLen {
			break
		}
	}
	out := b.String()
	if len(out) > maxDenyReasonLen {
		out = out[:maxDenyReasonLen]
	}
	return strings.TrimRight(out, "-")
}

/*
Limits on what a dynamic capture sniffer can cost Zoraxy. The sniff call
sits in front of every request of a tagged route, on the public edge, so
a slow client, a slow plugin or a burst of uploads must not be able to
hold memory or goroutines without bound.
*/
var (
	// sniffBodyReadTimeout is the total time a client gets to deliver the body
	// prefix the plugin asked for; a client that is slower is answered 408.
	// It covers the prefix only, the deadline is lifted before the rest of the
	// body streams to the upstream.
	sniffBodyReadTimeout = 10 * time.Second
	// sniffCallTimeout bounds one sniff call end to end, on top of the
	// client's own request context (a client that goes away cancels it).
	// A plugin that answers later counts as having skipped.
	sniffCallTimeout = 10 * time.Second
	// sniffMaxConcurrent is the most sniff calls in flight per plugin.
	sniffMaxConcurrent = 64
	// sniffMemoryBudget is the most memory the body captures of one plugin may
	// hold at once, estimated as sniffBodyCost times the prefix size per call.
	sniffMemoryBudget = 128 << 20
)

// sniffBodyCost is how many times the prefix size one capture holds at its peak:
// the prefix, its base64 form inside the JSON, and the JSON buffer.
const sniffBodyCost = 4

// sniffClient talks to the plugins on loopback. A request that goes through
// it carries the client's context, so a client that disconnects ends the call,
// and it never uses a proxy from the environment.
var sniffClient = &http.Client{
	Timeout: sniffCallTimeout,
	Transport: &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: sniffCallTimeout,
		DisableCompression:    true,
	},
}

// pluginDenyEnabled lets a dynamic capture plugin reject a request (286).
// It is off: a plugin that asks is treated as if it had skipped, so the
// request is forwarded as before. Start Zoraxy with -plugin_deny to turn it on.
var pluginDenyEnabled atomic.Bool

// SetPluginDenyEnabled turns the plugin deny (286) on or off.
func SetPluginDenyEnabled(on bool) { pluginDenyEnabled.Store(on) }

// PluginDenyEnabled reports whether a plugin may reject requests.
func PluginDenyEnabled() bool { return pluginDenyEnabled.Load() }

// sniffConcurrencyCap is the most sniff calls one plugin has in flight: the
// count limit, lowered so that the captures at their worst stay in the memory budget.
func sniffConcurrencyCap(limit int) int {
	c := sniffMaxConcurrent
	if limit > 0 {
		if byMemory := sniffMemoryBudget / (sniffBodyCost * limit); byMemory < c {
			c = byMemory
		}
	}
	if c < 4 {
		c = 4
	}
	return c
}

// logEvery prints a line at most once a minute per counter, so a flood of
// skipped requests cannot flood the log.
func logEvery(last *atomic.Int64, format string, args ...any) {
	now := time.Now().UnixNano()
	prev := last.Load()
	if now-prev < int64(time.Minute) || !last.CompareAndSwap(prev, now) {
		return
	}
	fmt.Println(fmt.Sprintf(format, args...))
}

// errNoReadDeadline means the response writer cannot bound a body read, so no
// body is read for the sniffer at all.
var errNoReadDeadline = errors.New("read deadline not supported")

// HandleDynamicRoute asks the plugin's sniff endpoint about the request.
// handled is true when the plugin took the request or denied it; denial is
// set only for a deny, so the caller can log it.
func (p *Plugin) HandleDynamicRoute(w http.ResponseWriter, r *http.Request, clientIP string) (handled bool, denial *Denial) {
	//Make sure p.Spec.DynamicCaptureSniff and p.Spec.DynamicCaptureIngress are not empty and start with /
	if !p.AcceptDynamicRoute() {
		return false, nil
	}

	//Make sure the paths start with / and do not end with /
	if !strings.HasPrefix(p.Spec.DynamicCaptureSniff, "/") {
		p.Spec.DynamicCaptureSniff = "/" + p.Spec.DynamicCaptureSniff
	}
	p.Spec.DynamicCaptureSniff = strings.TrimSuffix(p.Spec.DynamicCaptureSniff, "/")
	if !strings.HasPrefix(p.Spec.DynamicCaptureIngress, "/") {
		p.Spec.DynamicCaptureIngress = "/" + p.Spec.DynamicCaptureIngress
	}
	p.Spec.DynamicCaptureIngress = strings.TrimSuffix(p.Spec.DynamicCaptureIngress, "/")

	//Send the request to the sniff endpoint
	sniffURL, err := url.Parse("http://127.0.0.1:" + strconv.Itoa(p.AssignedPort) + p.Spec.DynamicCaptureSniff + "/")
	if err != nil {
		//Error when parsing the sniff URL, let the next plugin handle the request
		return false, nil
	}

	// A bounded number of sniff calls at a time. Beyond it the request is not
	// sniffed (as if the plugin had skipped), never queued: a burst, or a
	// plugin that stopped answering, cannot pile up requests or memory here.
	limit := sniffBodyLimit(p.Spec.DynamicCaptureSniffBodyKB)
	if n := p.sniffInflight.Add(1); n > int64(sniffConcurrencyCap(limit)) {
		p.sniffInflight.Add(-1)
		logEvery(&p.sniffBusyLog, "[plugins] %s: %d sniff calls in flight, requests are passed on without being sniffed until they finish", p.Spec.ID, n-1)
		return false, nil
	}
	defer p.sniffInflight.Add(-1)

	// Create an instance of CustomRequest with the original request's data
	forwardReq := zoraxy_plugin.EncodeForwardRequestPayload(r, clientIP)

	// A plugin that declared dynamic_capture_sniff_body_kb gets a bounded
	// prefix of the request body with its one sniff call. Only requests of
	// routes tagged for the plugin get here, so nothing else is read.
	if limit > 0 && requestHasBody(r) {
		err := attachSniffBody(w, r, &forwardReq, limit)
		switch {
		case err == nil:
		case errors.Is(err, errNoReadDeadline):
			// The writer cannot bound the read. Reading without a limit would
			// let a slow client hold the request, so the plugin gets the
			// headers only (it reports that bodies are not inspected).
			logEvery(&p.sniffNoDeadline, "[plugins] %s: the connection cannot take a read deadline, request bodies are not sent to the plugin", p.Spec.ID)
		case errors.Is(err, os.ErrDeadlineExceeded):
			// The client did not deliver the prefix in time. A read error ends
			// the connection's context, so the request cannot go on.
			http.Error(w, http.StatusText(http.StatusRequestTimeout), http.StatusRequestTimeout)
			return true, nil
		default:
			// The client broke off the upload. The request cannot complete,
			// and forwarding the part read so far would skip the sniffer.
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return true, nil
		}
	}

	// Encode the custom request object into JSON
	jsonData, err := json.Marshal(forwardReq)
	if err != nil {
		// Error when encoding the request, let the next plugin handle the request
		return false, nil
	}

	//Generate a unique request ID
	uniqueRequestID := uuid.New().String()

	// The sniff call ends when the client goes away or after sniffCallTimeout.
	ctx, cancel := context.WithTimeout(r.Context(), sniffCallTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", sniffURL.String(), bytes.NewReader(jsonData))
	if err != nil {
		// Error when creating the request, let the next plugin handle the request
		return false, nil
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Zoraxy-RequestID", uniqueRequestID)

	resp, err := sniffClient.Do(req)
	if err != nil {
		// Error when sending the request, let the next plugin handle the request
		return false, nil
	}
	// Only the status and headers matter; draining a little keeps the connection reusable.
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()

	if resp.StatusCode == int(zoraxy_plugin.ControlStatusCode_DENY) {
		if !pluginDenyEnabled.Load() {
			// Plugin deny is off: treat the answer as a skip. The request is
			// forwarded as if no sniffer had looked at it.
			logEvery(&p.sniffDenyLog, "[plugins] %s asked to reject a request; plugin deny is off (start Zoraxy with -plugin_deny to allow it), the request is passed on", p.Spec.ID)
			return false, nil
		}
		// Plugin asked Zoraxy to reject this request. Answer the client directly
		// and do not forward the request anywhere.
		status := http.StatusForbidden
		if v, err := strconv.Atoi(resp.Header.Get("X-Zoraxy-Deny-Status")); err == nil && v >= 400 && v <= 599 {
			status = v
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(status)
		w.Write([]byte(http.StatusText(status)))
		return true, &Denial{Status: status, Plugin: sanitizeDenyReason(p.Spec.ID), Reason: sanitizeDenyReason(resp.Header.Get("X-Zoraxy-Deny-Reason"))}
	}

	if resp.StatusCode != http.StatusOK {
		// Sniff endpoint did not return OK, let the next plugin handle the request
		return false, nil
	}

	p.dynamicRouteProxy.ServeHTTP(w, r, &dpcore.ResponseRewriteRuleSet{
		UseTLS:       false,
		OriginalHost: r.Host,
		ProxyDomain:  "127.0.0.1:" + strconv.Itoa(p.AssignedPort),
		NoCache:      true,
		PathPrefix:   p.Spec.DynamicCaptureIngress,
		AllowUpgrade: true,
		UpstreamHeaders: [][]string{
			{"X-Zoraxy-RequestID", uniqueRequestID},
		},
	})
	return true, nil
}

// sniffBodyMaxKB caps the body prefix a plugin can ask for.
const sniffBodyMaxKB = 1024

// sniffBodyLimit turns the declared KiB into bytes: 0 for none, at most 1 MiB.
func sniffBodyLimit(kb int) int {
	if kb <= 0 {
		return 0
	}
	if kb > sniffBodyMaxKB {
		kb = sniffBodyMaxKB
	}
	return kb * 1024
}

// requestHasBody reports whether the request carries a body (known length or chunked).
func requestHasBody(r *http.Request) bool {
	return r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0
}

// attachSniffBody reads at most limit bytes of the request body into the
// sniff payload and puts them back in front of the remaining body, so the
// upstream (or the plugin ingress) still sees the complete, unchanged request.
//
// The client has sniffBodyReadTimeout to deliver the prefix (os.ErrDeadlineExceeded
// when it does not); a writer that cannot set a read deadline gives
// errNoReadDeadline and nothing is read. The deadline is lifted again before
// the rest of the body streams on.
func attachSniffBody(w http.ResponseWriter, r *http.Request, payload *zoraxy_plugin.DynamicSniffForwardRequest, limit int) error {
	rc := http.NewResponseController(w)
	if err := rc.SetReadDeadline(time.Now().Add(sniffBodyReadTimeout)); err != nil {
		return errNoReadDeadline
	}
	original := r.Body
	// One byte more than the limit tells whether the body is longer; a body
	// that announces a shorter length is read to that length and no further.
	want := int64(limit) + 1
	if r.ContentLength >= 0 && r.ContentLength < want {
		want = r.ContentLength
	}
	buf := make([]byte, 0, want)
	var err error
	for len(buf) < cap(buf) && err == nil {
		var n int
		n, err = original.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
	}
	if errors.Is(err, io.EOF) {
		err = nil
	}
	if err != nil {
		// The connection is done for after a read error (the server cancels the
		// request context). The expired deadline stays: lifting it would make
		// the server wait for the rest of a stalled body before it answers.
		return err
	}
	rc.SetReadDeadline(time.Time{})
	r.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(buf), original), Closer: original}
	payload.BodyIncluded = true
	if len(buf) > limit {
		payload.BodyTruncated = true
		buf = buf[:limit]
	}
	payload.Body = buf
	return nil
}

type replayBody struct {
	io.Reader
	io.Closer
}
