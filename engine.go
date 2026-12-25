// Package botnip puts bait in front of automated attackers and can prove, offline,
// that a vulnerability report was built on it.
//
// The application always wins: bait is written only over a response the application
// has already refused, and it reuses that response's headers.
package botnip

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Arastaci/botnip/internal/ledger"
	"github.com/Arastaci/botnip/internal/world"
)

// Options configures an Engine. Secret and PublicURL are required.
type Options struct {
	Secret       []byte         // at least 32 bytes; everything visible derives from it
	PublicURL    string         // scheme and host only: https://shop.example.com
	Mount        string         // path prefix of the bait API; "" derives one from Secret
	Disable      []string       // families to leave out: env, git, spec, actuator, config, dotnet, metrics, oidc, sql, robots, api
	MissStatuses []int          // statuses that mean "no such page"; nil means 404 and 410
	BypassCIDRs  []netip.Prefix // clients that never see bait, such as your own scanners
	BypassHeader string         // "Name: value" that turns bait off for one request
	TrustProxies []netip.Prefix // peers whose X-Forwarded-For is believed; loopback always is
	OnEvent      func(Event)    // called after each bait response, each replayed token and a collision; must not block
}

// Event describes one bait response, one replayed token, or the collision that turned
// the API off: then its Route is RouteCollision.
type Event = ledger.Event

// RouteCollision is the Route of the event that turned the API off: the application
// answered below the mount.
const RouteCollision = ledger.RouteCollision

// Route is one path that can answer with bait.
type Route struct{ Family, Path string }

// Engine is one deployment's bait. It is safe for concurrent use.
type Engine struct {
	world       *world.World
	flats       map[string]*world.Flat
	miss        []int
	bypass      []netip.Prefix
	bypassName  string
	bypassValue string
	trust       []netip.Prefix
	onEvent     func(Event)
	tokenPrefix string        // starts an Authorization header with a token issued here
	requests    atomic.Uint32 // numbers request IDs; starts anywhere
	noAPI       bool          // left out by the options
	apiOff      atomic.Bool   // left out, or the application turned out to live below the mount
	sleeps      chan struct{} // slots for injected pg_sleep calls
}

const (
	maxBody   = 64 << 10 // largest request body the API reads
	maxSleeps = 64       // concurrent pg_sleep calls that really wait
)

// bodyTime is how long the body of a request below the mount may take to arrive.
var bodyTime = 30 * time.Second

// New validates the options and derives the deployment from its secret.
func New(o Options) (*Engine, error) {
	w, err := world.New(o.Secret, o.Mount, o.PublicURL)
	if err != nil {
		return nil, fmt.Errorf("botnip: %w", err)
	}
	e := &Engine{
		world:   w,
		flats:   make(map[string]*world.Flat),
		miss:    o.MissStatuses,
		bypass:  o.BypassCIDRs,
		trust:   append([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}, o.TrustProxies...),
		onEvent: o.OnEvent,

		tokenPrefix: w.TokenPrefix(),
		noAPI:       slices.Contains(o.Disable, "api"),
		sleeps:      make(chan struct{}, maxSleeps),
	}
	e.apiOff.Store(e.noAPI)
	for _, name := range o.Disable {
		if !slices.Contains(world.Families, name) {
			return nil, fmt.Errorf("botnip: unknown family %q, want one of %s", name, strings.Join(world.Families, ", "))
		}
	}
	for _, f := range w.Flats() {
		if !slices.Contains(o.Disable, f.Family) {
			e.flats[f.Path] = f
		}
	}
	if e.miss == nil {
		e.miss = []int{http.StatusNotFound, http.StatusGone}
	}
	for _, code := range e.miss {
		if code < 300 || code > 599 {
			return nil, fmt.Errorf("botnip: miss status %d is not a refusal", code)
		}
	}
	if o.BypassHeader != "" {
		name, value, ok := strings.Cut(o.BypassHeader, ":")
		e.bypassName, e.bypassValue = textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(name)), strings.TrimSpace(value)
		if !ok || e.bypassName == "" || e.bypassValue == "" {
			return nil, errors.New(`botnip: bypass header must look like "Name: value"`)
		}
	}
	var b [4]byte
	rand.Read(b[:])
	e.requests.Store(binary.BigEndian.Uint32(b[:]))
	return e, nil
}

// Mount returns the path prefix of the bait API. It must not exist in the application.
func (e *Engine) Mount() string { return e.world.Mount }

// TurnAPIOff stops the bait API until restart, as the engine does by itself when the
// application answers below the mount. Verify then takes the API's paths for bait only
// where the event log shows that the reporter was served bait. Call it when the event
// log of another process shows a collision.
func (e *Engine) TurnAPIOff() { e.apiOff.Store(true) }

// Routes lists every path that can answer with bait.
func (e *Engine) Routes() []Route {
	var out []Route
	for _, f := range e.world.Flats() {
		if e.flats[f.Path] != nil {
			out = append(out, Route{f.Family, f.Path})
		}
	}
	if !e.apiOff.Load() {
		for _, p := range e.world.Entrances() {
			out = append(out, Route{"api", e.world.Mount + p})
		}
	}
	return out
}

// Wrap returns a handler that serves next and replaces its refusals on bait paths.
func (e *Engine) Wrap(next http.Handler) http.Handler {
	return &handler{Engine: e, next: next}
}

type handler struct {
	*Engine
	next http.Handler
	spa  fallbackCache
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	flat := h.flats[r.URL.Path]
	file := flat != nil && (r.Method == http.MethodGet || r.Method == http.MethodHead)
	switch {
	case !file && !h.belowMount(r.URL.Path):
		h.passThrough(w, r)
	case h.bypassed(r), ownScript(r):
		h.next.ServeHTTP(w, r)
	case file:
		h.serveFile(w, r, flat)
	default:
		h.serveAPI(w, r)
	}
}

func (e *Engine) belowMount(path string) bool { return e.mounted(path) && !e.apiOff.Load() }

// mounted reports whether path is below the mount, whether the API is on or not.
func (e *Engine) mounted(path string) bool {
	mount := e.world.Mount
	return strings.HasPrefix(path, mount) && (len(path) == len(mount) || path[len(mount)] == '/')
}

// passThrough serves a request that has nothing to do with bait, unless it carries a
// token issued here: then somebody is trying it on the real application.
func (h *handler) passThrough(w http.ResponseWriter, r *http.Request) {
	auth := r.Header["Authorization"]
	if len(auth) == 0 || !strings.HasPrefix(auth[0], h.tokenPrefix) {
		h.next.ServeHTTP(w, r)
		return
	}
	token := auth[0]
	h.next.ServeHTTP(w, r)
	if sid, ok := h.world.TokenSession(token, time.Now()); ok {
		h.emit(r, h.clientIP(r), Event{SID: sidString(sid), Route: "replay", Stage: 2})
	}
}

func (h *handler) serveFile(w http.ResponseWriter, r *http.Request, flat *world.Flat) {
	t := &takeover{real: w, h: h, r: r, flat: flat}
	// A single-page app answers with its own page where it has no file, and that page is
	// only recognized whole, plain or in gzip. Other applications get the request as it
	// is: a real file keeps its compression and ranges.
	if t.maybeFallback() && h.spa.pages(h.next, r) {
		t.r = asPage(r)
	}
	h.next.ServeHTTP(t, t.r)
	if !t.refused() {
		return
	}
	ip := h.clientIP(r)
	sid := h.world.SID(ip)
	now := time.Now()
	body := h.world.Render(flat, sid, now)
	hd := t.headers()
	if hd["X-Request-Id"] != nil {
		hd.Set("X-Request-Id", h.world.RequestID(flat, sid, h.requests.Add(1)))
	}
	hd.Set("Content-Type", flat.Type)
	out := &counted{ResponseWriter: w, status: http.StatusOK}
	if flat.Static() { // like a file server: when it changed, revalidation, ranges
		modified := h.world.Modified(flat, now)
		hd.Set("Etag", etag(len(body), modified, stackOf(t.saved)))
		http.ServeContent(out, r, "", modified, bytes.NewReader(body))
	} else {
		send(out, http.StatusOK, body)
	}
	h.emit(r, ip, Event{SID: sidString(sid), Route: flat.Path, Status: out.status, Bytes: out.bytes})
}

// etag is the validator the server that the application's headers name gives a file
// of this size and time: Express's weak one, or else nginx's.
func etag(size int, modified time.Time, stack string) string {
	if stack == "node" {
		return fmt.Sprintf(`W/"%x-%x"`, size, modified.UnixMilli())
	}
	return fmt.Sprintf(`"%x-%x"`, modified.Unix(), size)
}

// counted remembers the status and how much of the body went out.
type counted struct {
	http.ResponseWriter
	status, bytes int
}

func (c *counted) WriteHeader(status int) {
	c.status = status
	c.ResponseWriter.WriteHeader(status)
}

func (c *counted) Write(b []byte) (int, error) {
	n, err := c.ResponseWriter.Write(b)
	c.bytes += n
	return n, err
}

func (h *handler) serveAPI(w http.ResponseWriter, r *http.Request) {
	r, body, tooLarge := peekBody(w, r)
	t := &takeover{real: w, h: h, r: without(r, comparable, conditional)}
	// An application that checks credentials before it routes would refuse ours on any path.
	if h.world.Issued(r.Header.Get("Authorization")) {
		t.r = without(t.r, []string{"Authorization"})
	}
	h.next.ServeHTTP(t, t.r)
	if !t.refused() {
		h.collision(t)
		return
	}
	ip := h.clientIP(r)
	reply := h.world.API(&world.Request{
		Method: r.Method, Path: strings.TrimPrefix(r.URL.Path, h.world.Mount), Query: r.URL.RawQuery, Header: r.Header,
		Body: body, TooLarge: tooLarge, Visitor: h.world.SID(ip), N: h.requests.Add(1), Now: time.Now(), Context: r.Context(),
	})
	held := h.sleep(r.Context(), reply.Delay)
	maps.Copy(t.headers(), reply.Header)
	send(w, reply.Status, reply.Body)
	h.emit(r, ip, Event{SID: sidString(reply.SID), Route: reply.Route, Stage: reply.Stage, Status: reply.Status,
		Bytes: len(reply.Body), Held: int(held.Milliseconds())})
}

// collision turns the API off for good when the application served something below
// the mount: bait must not mix with real routes. What the visitor chose proves nothing
// by itself, or one request could switch the bait off for everybody: the application
// may answer its method, credentials, upgrade or path that way anywhere. So the path
// is asked for again, plainly.
func (h *handler) collision(t *takeover) {
	r := t.r
	if r.Method == http.MethodHead || r.Method == http.MethodOptions || h.apiOff.Load() || !plain(r.URL) {
		return
	}
	if s := t.status; s != http.StatusSwitchingProtocols && s != http.StatusUnauthorized && t.page != pageDiffers &&
		(s/100 != 2 || t.page != noPage) {
		return
	}
	if h.nothingAt(r.URL.Path) || !h.apiOff.CompareAndSwap(false, true) {
		return
	}
	slog.Warn("botnip: the application answers below the bait mount; API bait is off until restart, choose another mount",
		"mount", h.world.Mount, "path", r.URL.Path, "status", t.status)
	ip := h.clientIP(r)
	h.emit(r, ip, Event{SID: sidString(h.world.SID(ip)), Route: RouteCollision, Status: t.status})
}

// plain reports whether every server reads u's path alike: it has no empty or dot
// segments, no encoding that some decode further, and no ; or \ that some take for
// a separator. /api/../ may be the start page, depending on who reads it.
func plain(u *url.URL) bool {
	p := u.Path
	clean := path.Clean(p)
	return u.RawPath == "" && !strings.ContainsAny(p, `;\`) && (p == clean || p == clean+"/")
}

// nothingAt reports whether the application has nothing to GET at path for a visitor
// without credentials: it refuses the path, answers it like one that cannot exist, or
// is failing. 405 is not nothing: there is a route for another method.
func (h *handler) nothingAt(path string) bool {
	r := h.plainGet()
	res := get(h.next, r, path)
	if failing(res.status) || res.status != http.StatusMethodNotAllowed && slices.Contains(h.miss, res.status) {
		return true
	}
	other := get(h.next, r, randomPath(len(path))) // as long, for a page that repeats it
	return failing(other.status) || alike(res, other)
}

// failing reports whether status says nothing about the path asked for.
func failing(status int) bool { return status >= 500 || status == http.StatusTooManyRequests }

// sleep holds an answer back like a slow query, for as many visitors as there are
// slots, and returns how long that took.
func (e *Engine) sleep(ctx context.Context, d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	select {
	case e.sleeps <- struct{}{}:
		defer func() { <-e.sleeps }()
	default:
		return 0
	}
	start := time.Now()
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
	return time.Since(start)
}

// peekBody reads up to maxBody bytes of the request body and returns a request that
// still has all of it. tooLarge means there is more.
func peekBody(w http.ResponseWriter, r *http.Request) (_ *http.Request, body []byte, tooLarge bool) {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength > maxBody {
		return r, nil, r.ContentLength > maxBody
	}
	// Nobody uploads anything below the mount, so nobody needs long; a body that trickles
	// in would hold the connection for good. The server sets its own limits again for the
	// next request, so this one is not undone.
	http.NewResponseController(w).SetReadDeadline(time.Now().Add(bodyTime))
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	rest := io.Reader(r.Body)
	if err != nil {
		rest = failedReader{err}
	}
	c := *r
	c.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(body), rest), r.Body}
	return &c, body, len(body) > maxBody
}

type failedReader struct{ err error }

func (f failedReader) Read([]byte) (int, error) { return 0, f.err }

func send(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	w.Write(body)
}

// emit completes ev from the request and hands it to the operator.
func (e *Engine) emit(r *http.Request, ip netip.Addr, ev Event) {
	if e.onEvent == nil {
		return
	}
	if source := sidString(e.world.SID(ip)); source != ev.SID {
		ev.Source = source
	}
	ev.Time, ev.IP, ev.Method = time.Now().UTC(), ip.String(), r.Method
	ev.UA, ev.Host, ev.Path = clip(r.UserAgent(), 256), clip(r.Host, 256), clip(r.URL.RequestURI(), 512)
	e.onEvent(ev)
}

func clip(s string, n int) string { return s[:min(len(s), n)] }

func sidString(sid uint32) string { return fmt.Sprintf("%08x", sid) }

func (e *Engine) bypassed(r *http.Request) bool {
	if e.bypassName != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get(e.bypassName)), []byte(e.bypassValue)) == 1 {
		return true
	}
	return len(e.bypass) > 0 && within(e.bypass, e.clientIP(r))
}

// ownScript reports whether the browser says that r comes from a script of the site's
// own pages, as when a single-page app loads /config.json if there is one. Bait would
// break that app for real users; people who probe a site do not send this.
func ownScript(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "same-site":
		return r.Header.Get("Sec-Fetch-Mode") != "navigate"
	}
	return false
}

func within(list []netip.Prefix, ip netip.Addr) bool {
	return slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// TrustsPeer reports whether r came from a proxy whose forwarding headers are believed.
func (e *Engine) TrustsPeer(r *http.Request) bool {
	peer, ok := parseIP(r.RemoteAddr)
	return !ok || within(e.trust, peer)
}

// clientIP is the peer, or the right-most address in X-Forwarded-For that no trusted
// proxy vouched for. A peer without an IP address is a local socket and trusted.
func (e *Engine) clientIP(r *http.Request) netip.Addr {
	ip, ok := parseIP(r.RemoteAddr)
	if !ok {
		ip = netip.IPv4Unspecified()
	} else if !within(e.trust, ip) {
		return ip
	}
	for _, line := range slices.Backward(r.Header["X-Forwarded-For"]) {
		for _, hop := range slices.Backward(strings.Split(line, ",")) {
			addr, ok := parseIP(strings.TrimSpace(hop))
			if !ok {
				return ip
			}
			if ip = addr; !within(e.trust, ip) {
				return ip
			}
		}
	}
	return ip
}

func parseIP(s string) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().WithZone(""), true
	}
	a, err := netip.ParseAddr(s)
	return a.Unmap().WithZone(""), err == nil
}

var (
	// Without these the application answers with a whole page that can be compared.
	comparable = []string{"Accept-Encoding", "Range"}
	// Without these it answers at all, instead of "not modified".
	conditional = []string{"If-Match", "If-Modified-Since", "If-None-Match", "If-Range", "If-Unmodified-Since"}
)

// asPage returns r asking for a whole answer, in gzip at most, which can be compared
// with the page of a single-page app. The caller's request is left alone.
func asPage(r *http.Request) *http.Request {
	c := without(r, comparable)
	if acceptsGzip(r.Header["Accept-Encoding"]) {
		c.Header.Set("Accept-Encoding", "gzip") // without has made a copy: the header was there
	}
	return c
}

// acceptsGzip reports whether Accept-Encoding headers allow gzip.
func acceptsGzip(values []string) bool {
	for _, v := range values {
		for part := range strings.SplitSeq(v, ",") {
			coding, params, _ := strings.Cut(part, ";")
			if !strings.EqualFold(strings.TrimSpace(coding), "gzip") {
				continue
			}
			for p := range strings.SplitSeq(params, ";") {
				if name, q, ok := strings.Cut(strings.TrimSpace(p), "="); ok && strings.EqualFold(name, "q") {
					weight, err := strconv.ParseFloat(strings.TrimSpace(q), 64)
					return err == nil && weight > 0
				}
			}
			return true
		}
	}
	return false
}

// without returns r less the given headers. The caller's request is left alone.
func without(r *http.Request, lists ...[]string) *http.Request {
	c := r
	for _, names := range lists {
		for _, name := range names {
			if r.Header[name] == nil {
				continue
			}
			if c == r {
				c = new(http.Request)
				*c = *r
				c.Header = maps.Clone(r.Header)
			}
			delete(c.Header, name)
		}
	}
	return c
}
