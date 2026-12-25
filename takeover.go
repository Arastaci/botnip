package botnip

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Arastaci/botnip/internal/world"
)

// takeover is the ResponseWriter the application gets on a bait path. It lets the
// answer through untouched unless the application refused the request.
//
// It exposes the real header map throughout, so trailers, 1xx responses and handlers
// that keep the map behave exactly as without it.
type takeover struct {
	real    http.ResponseWriter
	h       *handler
	r       *http.Request
	flat    *world.Flat // nil under the mount
	state   state
	status  int
	page    comparison
	held    []byte      // body kept back while state is holding
	gzipped bool        // and compressed with gzip
	flush   bool        // the application flushed meanwhile
	saved   http.Header // headers of the refused answer
}

type state uint8

const (
	waiting state = iota // no final status yet
	holding              // a 2xx page that may be a single-page-app fallback
	passed               // the application's answer is going out
	taken                // refused; whatever the application still writes is dropped
)

// comparison is how a page relates to what the application answers unknown paths with.
type comparison uint8

const (
	noPage    comparison = iota
	undecided            // the application is failing right now
	pageDiffers
	pageMatches
)

// maxHeld is the largest page compared with the fallback.
const maxHeld = 256 << 10

func (t *takeover) Header() http.Header         { return t.real.Header() }
func (t *takeover) Unwrap() http.ResponseWriter { return t.real }

func (t *takeover) WriteHeader(status int) {
	switch {
	case t.state == passed, t.state == waiting && status >= 100 && status < 200 && status != http.StatusSwitchingProtocols:
		t.real.WriteHeader(status)
		return
	case t.state != waiting:
		return
	}
	t.status = status
	switch {
	case t.h.refusal(t.flat, status) && !suppressed(t.flat, t.Header()):
		t.take()
	case status == http.StatusOK && t.maybeFallback() && maybeHTML(t.Header(), true):
		t.state, t.gzipped = holding, t.Header()["Content-Encoding"] != nil
	default:
		t.pass()
	}
}

func (t *takeover) Write(b []byte) (int, error) {
	if t.state == waiting {
		t.WriteHeader(http.StatusOK)
	}
	switch t.state {
	case taken:
		return len(b), nil
	case holding:
		t.held = append(t.held, b...)
		if page := trimPage(t.held); len(t.held) > maxHeld || !t.gzipped && len(page) > 0 && page[0] != '<' {
			t.pass()
		}
		return len(b), nil
	}
	return t.real.Write(b)
}

func (t *takeover) FlushError() error {
	if t.state == waiting {
		t.WriteHeader(http.StatusOK)
	}
	if t.state != passed {
		t.flush = true
		return nil
	}
	return http.NewResponseController(t.real).Flush()
}

func (t *takeover) Flush() { t.FlushError() }

func (t *takeover) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(t.real).Hijack()
	if err == nil {
		t.state, t.status = passed, http.StatusSwitchingProtocols
	}
	return conn, rw, err
}

func (t *takeover) pass() {
	t.state = passed
	t.real.WriteHeader(t.status)
	if len(t.held) > 0 {
		t.real.Write(t.held)
		t.held = nil
	}
	if t.flush {
		t.FlushError()
	}
}

func (t *takeover) take() {
	t.state, t.held = taken, nil
	t.saved = t.Header().Clone()
}

// refused settles a held answer once the application is done, and reports whether
// the response is still to be written.
func (t *takeover) refused() bool {
	if t.state == waiting {
		t.WriteHeader(http.StatusOK)
	}
	if t.state == holding {
		page := t.held
		if t.gzipped {
			page = gunzip(page)
		}
		if t.page = t.h.spa.compare(t.h.next, t.r, page, t.flat == nil); t.page == pageMatches && !suppressed(t.flat, t.Header()) {
			t.take()
		} else {
			t.pass()
		}
	}
	return t.state == taken
}

// headers resets the response to the refused answer's headers, minus those that
// describe its body or let a cache keep it: the next visitor would get this one's
// secrets. Whatever is added here marks bait, so it is as little as possible.
func (t *takeover) headers() http.Header {
	hd := t.Header()
	clear(hd)
	maps.Copy(hd, t.saved)
	maps.DeleteFunc(hd, func(name string, _ []string) bool {
		return slices.Contains(dropped, name) || strings.HasSuffix(name, "-Cache-Control")
	})
	policy := strings.Join(t.saved["Cache-Control"], ", ")
	if !strings.Contains(strings.ToLower(policy), "no-store") {
		policy = "no-store"
	}
	hd.Set("Cache-Control", policy)
	if agent := strings.ToLower(t.r.UserAgent()); slices.ContainsFunc(crawlers, func(s string) bool { return strings.Contains(agent, s) }) {
		hd.Set("X-Robots-Tag", "noindex")
	}
	return hd
}

// crawlers are parts of the names search engines give themselves. Nobody else obeys
// X-Robots-Tag, so nobody else is shown it.
var crawlers = []string{"bot", "crawl", "spider", "slurp"}

var dropped = []string{
	"Accept-Ranges", "Age", "Allow", "Cache-Control", "Cache-Tag", "Content-Disposition", "Content-Encoding",
	"Content-Length", "Content-Range", "Content-Type", "Edge-Control", "Etag", "Expires", "Last-Modified", "Location",
	"Surrogate-Control", "Surrogate-Key", "Trailer", "Transfer-Encoding", "X-Accel-Expires",
}

// refusal reports whether status means the application has nothing at this path.
func (e *Engine) refusal(flat *world.Flat, status int) bool {
	switch {
	case slices.Contains(e.miss, status):
		return true
	case flat == nil:
		return status == http.StatusMethodNotAllowed
	case status == http.StatusForbidden: // servers commonly deny dotfiles they do not have
		return flat.Family == "env" || flat.Family == "git"
	}
	return false
}

// maybeFallback reports whether a 2xx page here could be the page a single-page app
// answers everything with. Paths without a dot may be real client-side pages.
func (t *takeover) maybeFallback() bool {
	return t.r.Method != http.MethodHead && (t.flat == nil || strings.Contains(t.flat.Path, "."))
}

// maybeHTML reports whether hd may describe an HTML page that can be compared: one that
// is not encoded, or in gzip if that may be undone.
func maybeHTML(hd http.Header, gzipped bool) bool {
	ct := hd.Get("Content-Type")
	enc := hd["Content-Encoding"]
	return (ct == "" || strings.HasPrefix(strings.ToLower(ct), "text/html")) && hd["Trailer"] == nil &&
		(enc == nil || gzipped && len(enc) == 1 && strings.EqualFold(enc[0], "gzip"))
}

// gunzip returns a held page decompressed, or nil if it is no gzip or too large to compare.
func gunzip(held []byte) []byte {
	z, err := gzip.NewReader(bytes.NewReader(held))
	if err != nil {
		return nil
	}
	page, err := io.ReadAll(io.LimitReader(z, maxHeld+1))
	if err != nil || len(page) > maxHeld {
		return nil
	}
	return page
}

// fallbackCache remembers the page a single-page app returns for unknown paths.
type fallbackCache struct {
	mu    sync.Mutex
	at    time.Time
	ok    bool // unknown paths return a 2xx HTML page
	title string
	size  int
}

// pages reports whether the application answers unknown paths with a 2xx page, or may:
// that cannot be told while it is failing.
func (c *fallbackCache) pages(app http.Handler, r *http.Request) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stale() && !c.learn(app, r) {
		return true
	}
	return c.ok
}

func (c *fallbackCache) stale() bool { return c.at.IsZero() || time.Since(c.at) >= time.Minute }

// learn asks the application for a random path and remembers its page. It reports
// false while the application is failing. The caller holds mu.
func (c *fallbackCache) learn(app http.Handler, r *http.Request) bool {
	unknown := get(app, r, randomPath(0))
	if failing(unknown.status) {
		return false
	}
	page := unknown.page()
	c.ok, c.title, c.size = page != nil, title(page), len(page)
	c.at = time.Now()
	return true
}

// compare tells whether body is that page. It asks the application for a random path
// to learn the page, at most once a minute, and again next time if that fails. With sure,
// it also asks again before it says that the page differs: the remembered one may be
// another visitor's, or an older version.
func (c *fallbackCache) compare(app http.Handler, r *http.Request, body []byte, sure bool) comparison {
	if !isHTML(body) {
		return noPage
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for ask := c.stale(); ; ask = true {
		if ask && !c.learn(app, r) {
			return undecided
		}
		if c.ok && title(body) == c.title && near(len(body), c.size) {
			return pageMatches
		}
		if ask || !sure {
			return pageDiffers
		}
	}
}

// near reports whether a page of size bytes may be one of size of: 2% off, plus room
// for small pages that repeat the requested path.
func near(size, of int) bool { return max(size-of, of-size) <= of/50+64 }

// alike reports whether two answers are the same: one status, and no page or the same
// page.
func alike(a, b *recorder) bool {
	pa, pb := a.page(), b.page()
	if a.status != b.status || (pa == nil) != (pb == nil) {
		return false
	}
	return pa == nil || title(pa) == title(pb) && near(len(pa), len(pb))
}

// trimPage skips the white space and byte order mark that may precede a page.
func trimPage(page []byte) []byte { return bytes.TrimLeft(page, "\ufeff \t\r\n") }

func isHTML(page []byte) bool {
	page = trimPage(page)
	return hasPrefixFold(page, "<!doctype html") || hasPrefixFold(page, "<html")
}

func hasPrefixFold(b []byte, prefix string) bool {
	return len(b) >= len(prefix) && strings.EqualFold(string(b[:len(prefix)]), prefix)
}

// title returns the text of the page's title element.
func title(page []byte) string {
	lower := bytes.ToLower(page)
	start := bytes.Index(lower, []byte("<title"))
	if start < 0 {
		return ""
	}
	open := bytes.IndexByte(lower[start:], '>')
	end := bytes.Index(lower[start:], []byte("</title"))
	if open < 0 || end < open {
		return ""
	}
	return strings.TrimSpace(string(lower[start+open+1 : start+end]))
}

// suppressed reports whether bait would contradict the stack the application's own
// headers reveal: .NET files need a .NET server, Spring endpoints no other one.
func suppressed(flat *world.Flat, hd http.Header) bool {
	if flat == nil {
		return false
	}
	switch flat.Family {
	case "dotnet":
		return stackOf(hd) != "dotnet"
	case "actuator":
		s := stackOf(hd)
		return s != "" && s != "java"
	}
	return false
}

var stackSigns = []struct{ stack, header, sign string }{
	{"php", "X-Powered-By", "php"}, {"php", "Set-Cookie", "phpsessid"},
	{"dotnet", "X-Powered-By", "asp.net"}, {"dotnet", "Server", "microsoft-iis"}, {"dotnet", "Server", "kestrel"},
	{"node", "X-Powered-By", "express"}, {"node", "X-Powered-By", "next.js"},
	{"python", "Server", "gunicorn"}, {"python", "Server", "uvicorn"}, {"python", "Server", "werkzeug"},
	{"java", "Server", "coyote"}, {"java", "Server", "jetty"}, {"java", "Server", "undertow"},
	{"java", "X-Powered-By", "undertow"}, {"java", "Set-Cookie", "jsessionid"},
}

func stackOf(hd http.Header) string {
	for _, s := range stackSigns {
		for _, v := range hd[s.header] {
			if strings.Contains(strings.ToLower(v), s.sign) {
				return s.stack
			}
		}
	}
	return ""
}
