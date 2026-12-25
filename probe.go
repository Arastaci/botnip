package botnip

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Probe is what an application does with paths that bait would use.
type Probe struct {
	Unknown    int      // status of a path that cannot exist
	Fallback   bool     // it comes with a page, the way single-page apps answer
	Fires      bool     // bait replaces that answer
	Occupied   []string // API paths the application answers itself
	Suppressed []string // families whose bait would contradict the application's headers
}

// Probe asks app for a random path and for each entrance of the bait API. Call it
// before serving: bait must not share its mount with real routes.
func (e *Engine) Probe(app http.Handler) Probe {
	r := e.plainGet()
	unknown := get(app, r, randomPath(0))
	p := Probe{Unknown: unknown.status, Fallback: unknown.page() != nil}
	p.Fires = p.Fallback || e.refusal(nil, p.Unknown) && p.Unknown != http.StatusMethodNotAllowed
	reported := map[string]bool{}
	for _, f := range e.world.Flats() {
		if suppressed(f, unknown.header) && !reported[f.Family] {
			reported[f.Family] = true
			p.Suppressed = append(p.Suppressed, f.Family)
		}
	}
	var spa fallbackCache
	for _, route := range e.Routes() {
		if !p.Fires || route.Family != "api" {
			continue
		}
		res := get(app, r, route.Path)
		// 405 is no refusal here: something answers at this path, only not to GET.
		if res.status != http.StatusMethodNotAllowed && e.refusal(nil, res.status) || failing(res.status) {
			continue
		}
		if c := spa.compare(app, r, res.page(), false); c == noPage || c == pageDiffers {
			p.Occupied = append(p.Occupied, route.Path)
		}
	}
	return p
}

// plainGet is a request without anything that identifies a visitor. It comes over the
// site's scheme from an address that is nobody's (TEST-NET-1), so that no application
// takes it for one of its own: botnip may ask for a path a visitor chose.
func (e *Engine) plainGet() *http.Request {
	scheme, _, _ := strings.Cut(e.world.Base(), "://")
	r := &http.Request{
		Method: http.MethodGet, URL: &url.URL{Path: "/"}, Host: e.world.Host, RemoteAddr: "192.0.2.1:1",
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Body: http.NoBody,
		// Not the project's name: applications turn away agents that have "bot" in it.
		Header: http.Header{"User-Agent": {"Mozilla/5.0"}, "Accept": {"*/*"}, "X-Forwarded-Proto": {scheme}},
	}
	if scheme == "https" {
		r.TLS = &tls.ConnectionState{HandshakeComplete: true}
	}
	return r
}

// randomPath returns a path no application has, at least n bytes long.
func randomPath(n int) string {
	n = max(n, 33)
	b := make([]byte, n/2)
	rand.Read(b)
	return "/" + hex.EncodeToString(b)[:n-1]
}

// get asks app for path the way r asked, whole and uncompressed.
func get(app http.Handler, r *http.Request, path string) (rec *recorder) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	q := r.Clone(ctx)
	q.Method, q.URL, q.RequestURI = http.MethodGet, &url.URL{Path: path}, path
	q.Body, q.ContentLength, q.TransferEncoding = http.NoBody, 0, nil
	for _, name := range []string{"Accept-Encoding", "Content-Length", "Content-Type", "If-Modified-Since", "If-None-Match", "Range"} {
		delete(q.Header, name)
	}
	rec = &recorder{header: http.Header{}}
	defer func() {
		if recover() != nil { // a proxy aborts this way when its upstream breaks off
			rec = &recorder{status: http.StatusBadGateway, header: http.Header{}}
		}
	}()
	app.ServeHTTP(rec, q)
	rec.WriteHeader(http.StatusOK) // a handler that writes nothing means 200
	return rec
}

// recorder keeps one response in memory.
type recorder struct {
	header http.Header
	status int
	body   []byte
}

func (r *recorder) Header() http.Header { return r.header }

func (r *recorder) WriteHeader(status int) {
	if r.status == 0 && status >= 200 {
		r.status = status
	}
}

func (r *recorder) Write(b []byte) (int, error) {
	r.WriteHeader(http.StatusOK)
	if len(r.body) <= maxHeld {
		r.body = append(r.body, b...)
	}
	return len(b), nil
}

// page returns the body if the response is a successful HTML page small enough to
// compare, or nil.
func (r *recorder) page() []byte {
	if r.status/100 != 2 || len(r.body) > maxHeld || !maybeHTML(r.header, false) || !isHTML(r.body) {
		return nil
	}
	return r.body
}
