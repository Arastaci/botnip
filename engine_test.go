package botnip

import (
	"bufio"
	"compress/gzip"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/http/httputil"
	"net/netip"
	"net/textproto"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

const publicURL = "https://shop.example.com"

func newSecret() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

func newEngine(t testing.TB, o Options) *Engine {
	t.Helper()
	if o.Secret == nil {
		o.Secret = newSecret()
	}
	if o.PublicURL == "" {
		o.PublicURL = publicURL
	}
	e, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// serve starts h on a real socket, so framing and connection handling are the server's.
func serve(t testing.TB, h http.Handler) string {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s.URL
}

type response struct {
	status int
	header http.Header
	body   string
}

func fetch(t testing.TB, method, target string, header ...string) response {
	t.Helper()
	req, err := http.NewRequest(method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
		if header[i] == "Host" {
			req.Host = header[i+1]
		}
	}
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response{res.StatusCode, res.Header, string(body)}
}

func (r response) isBait(e *Engine) bool { return len(e.world.Keys.Scan([]byte(r.body))) > 0 }

// wire describes everything a client can observe about a GET except the Date header
// and chunk boundaries.
func wire(t testing.TB, base, path string) string {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAccept-Encoding: gzip\r\n\r\n", path)
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(res.Body)
	res.Header.Del("Date")
	return fmt.Sprint(res.Status, res.Header, res.ContentLength, res.TransferEncoding, res.Trailer, err, string(body))
}

func TestApplicationAnswersPassUntouched(t *testing.T) {
	big := strings.Repeat("<p>x</p>", 60_000)
	answers := map[string]http.HandlerFunc{
		"200 json": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Etag", `"a"`)
			fmt.Fprint(w, `{"real":true}`)
		},
		"200 streamed": func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "a")
			w.(http.Flusher).Flush()
			io.WriteString(w, "b")
		},
		"200 empty":      func(w http.ResponseWriter, r *http.Request) {},
		"200 flush only": func(w http.ResponseWriter, r *http.Request) { http.NewResponseController(w).Flush() },
		"200 real page": func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "<!doctype html><title>"+r.URL.Path+"</title>")
		},
		"200 large page": func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "<html>"+big) },
		"200 json as html": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `{"real":true}`)
		},
		"204": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) },
		"302": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/login", 302) },
		"401": func(w http.ResponseWriter, r *http.Request) { http.Error(w, "who are you", 401) },
		"500": func(w http.ResponseWriter, r *http.Request) { http.Error(w, "oops", 500) },
	}
	for name, app := range answers {
		t.Run(name, func(t *testing.T) {
			e := newEngine(t, Options{})
			direct, wrapped := serve(t, app), serve(t, e.Wrap(app))
			for _, route := range append(e.Routes(), Route{Path: "/"}, Route{Path: "/other"}) {
				if want, got := wire(t, direct, route.Path), wire(t, wrapped, route.Path); got != want {
					t.Fatalf("%s changed:\n got %.300q\nwant %.300q", route.Path, got, want)
				}
			}
		})
	}
}

// refuse answers every request with one status and the headers of a real stack.
func refuse(status int, header ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < len(header); i += 2 {
			w.Header().Add(header[i], header[i+1])
		}
		w.WriteHeader(status)
		io.WriteString(w, "refused")
	}
}

func TestRefusalBecomesBait(t *testing.T) {
	var events []Event
	e := newEngine(t, Options{OnEvent: func(ev Event) { events = append(events, ev) }})
	base := serve(t, e.Wrap(refuse(404,
		"X-Powered-By", "Express", "Set-Cookie", "sid=1", "X-Request-Id", "app-7", "Cache-Control", "public, max-age=600",
		"CDN-Cache-Control", "max-age=600", "Edge-Control", "max-age=600", "Content-Type", "application/json", "ETag", `"z"`,
		"Content-Encoding", "identity")))
	res := fetch(t, "GET", base+"/.env?x=1", "User-Agent", "probe/1")
	if res.status != 200 || !strings.Contains(res.body, "DB_PASSWORD=") {
		t.Fatalf("got %d %q", res.status, res.body)
	}
	for name, want := range map[string]string{
		"X-Powered-By": "Express", "Set-Cookie": "sid=1", "Cache-Control": "no-store", "X-Robots-Tag": "",
		"Content-Type": "text/plain; charset=utf-8", "Cdn-Cache-Control": "", "Edge-Control": "", "Content-Encoding": "", "Server": "",
	} {
		if got := res.header.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if tag := res.header.Get("Etag"); !strings.HasPrefix(tag, `W/"`) { // Express's own kind, never the refusal's "z"
		t.Errorf("Etag = %q", tag)
	}
	if hits := e.world.Keys.Scan([]byte(res.header.Get("X-Request-Id"))); len(hits) != 1 {
		t.Errorf("X-Request-Id %q carries no mark", res.header.Get("X-Request-Id"))
	}
	if len(events) != 1 || events[0].Path != "/.env?x=1" || events[0].Route != "/.env" || events[0].UA != "probe/1" || events[0].Bytes != len(res.body) {
		t.Errorf("events: %+v", events)
	}

	if bot := fetch(t, "GET", base+"/.env", "User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1)"); bot.header.Get("X-Robots-Tag") != "noindex" {
		t.Errorf("a search engine may index the bait: %v", bot.header)
	}
	head := fetch(t, "HEAD", base+"/.env")
	if head.status != 200 || head.body != "" || head.header.Get("Content-Length") != fmt.Sprint(len(res.body)) {
		t.Errorf("HEAD: %d, length %s, want %d", head.status, head.header.Get("Content-Length"), len(res.body))
	}
	if post := fetch(t, "POST", base+"/.env"); post.status != 404 || post.body != "refused" {
		t.Errorf("POST to a file: %d %q", post.status, post.body)
	}
}

// A leaked file comes from a file server, which says when it changed and answers
// revalidation and ranges. Generated answers such as /metrics do not.
func TestBaitFilesActLikeFiles(t *testing.T) {
	var events []Event
	e := newEngine(t, Options{OnEvent: func(ev Event) { events = append(events, ev) }})
	base := serve(t, e.Wrap(refuse(404)))
	first := fetch(t, "GET", base+"/backup.sql")
	tag, changed := first.header.Get("Etag"), first.header.Get("Last-Modified")
	modified, err := http.ParseTime(changed)
	if first.status != 200 || first.header.Get("Accept-Ranges") != "bytes" || !strings.HasPrefix(tag, `"`) || err != nil || !modified.Before(time.Now()) {
		t.Fatalf("%d, Etag %q, Last-Modified %q, Accept-Ranges %q", first.status, tag, changed, first.header.Get("Accept-Ranges"))
	}
	for _, d := range regexp.MustCompile(`\d{4}-\d\d-\d\d \d\d:\d\d:\d\d`).FindAllString(first.body, -1) {
		if at, _ := time.Parse(time.DateTime, d); !at.Before(modified) {
			t.Errorf("the dump holds %s, but changed last at %s", d, changed)
		}
	}
	if again := fetch(t, "GET", base+"/backup.sql", "If-None-Match", tag); again.status != 304 || again.body != "" {
		t.Errorf("revalidation: %d %q", again.status, again.body)
	}
	if part := fetch(t, "GET", base+"/backup.sql", "Range", "bytes=0-9"); part.status != 206 || part.body != first.body[:10] {
		t.Errorf("range: %d %q", part.status, part.body)
	}
	if len(events) != 3 || events[1].Status != 304 || events[1].Bytes != 0 || events[2].Status != 206 || events[2].Bytes != 10 {
		t.Errorf("events: %+v", events)
	}
	if m := fetch(t, "GET", base+"/metrics"); m.status != 200 || m.header.Get("Last-Modified") != "" || m.header.Get("Etag") != "" {
		t.Errorf("a generated answer has file headers: %d %v", m.status, m.header)
	}
	if again := fetch(t, "GET", base+"/backup.sql"); again.header.Get("Etag") != tag || again.header.Get("Last-Modified") != changed {
		t.Errorf("the file changed between two requests: %v", again.header)
	}
}

// An application that already forbids storing keeps its own wording.
func TestOwnCachePolicyIsKept(t *testing.T) {
	e := newEngine(t, Options{})
	for own, want := range map[string]string{
		"private, no-cache, no-store, max-age=0": "private, no-cache, no-store, max-age=0",
		"private, max-age=60":                    "no-store",
	} {
		base := serve(t, e.Wrap(refuse(404, "Cache-Control", own)))
		if got := fetch(t, "GET", base+"/.env").header.Get("Cache-Control"); got != want {
			t.Errorf("application sends %q: bait has %q, want %q", own, got, want)
		}
	}
}

func TestMissRules(t *testing.T) {
	for _, c := range []struct {
		status int
		path   string
		header []string
		opt    Options
		bait   bool
	}{
		{404, "/.env", nil, Options{}, true},
		{410, "/backup.sql", nil, Options{}, true},
		{403, "/.env", nil, Options{}, true},
		{403, "/.git/config", nil, Options{}, true},
		{403, "/config.json", nil, Options{}, false},
		{405, "/config.json", nil, Options{}, false},
		{401, "/.env", nil, Options{}, false},
		{401, "/.env", nil, Options{MissStatuses: []int{401}}, true},
		{404, "/.env", nil, Options{MissStatuses: []int{401}}, false},
		{404, "/.env", nil, Options{Disable: []string{"env"}}, false},
		{404, "/appsettings.json", nil, Options{}, false},
		{404, "/appsettings.json", []string{"X-Powered-By", "Express"}, Options{}, false},
		{404, "/appsettings.json", []string{"Server", "Kestrel"}, Options{}, true},
		{404, "/web.config", []string{"X-Powered-By", "ASP.NET"}, Options{}, true},
		{404, "/actuator/env", nil, Options{}, true},
		{404, "/actuator/env", []string{"Set-Cookie", "JSESSIONID=1"}, Options{}, true},
		{404, "/actuator/env", []string{"Set-Cookie", "PHPSESSID=1"}, Options{}, false},
		{404, "/env", []string{"Server", "gunicorn"}, Options{}, false},
		{404, "/health", nil, Options{}, false},
	} {
		e := newEngine(t, c.opt)
		res := fetch(t, "GET", serve(t, e.Wrap(refuse(c.status, c.header...)))+c.path)
		if res.isBait(e) != c.bait || !c.bait && (res.status != c.status || res.body != "refused") {
			t.Errorf("%d on %s with %v %v: bait %v, want %v", c.status, c.path, c.header, c.opt, res.isBait(e), c.bait)
		}
	}
}

func TestBypassSeesTheApplication(t *testing.T) {
	e := newEngine(t, Options{BypassHeader: "X-Scan: letmein", BypassCIDRs: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}})
	base := serve(t, e.Wrap(refuse(404)))
	for _, c := range []struct {
		header []string
		bait   bool
	}{
		{nil, true},
		{[]string{"X-Scan", "letmein"}, false},
		{[]string{"X-Scan", "wrong"}, true},
		{[]string{"X-Forwarded-For", "203.0.113.9"}, false},
		{[]string{"X-Forwarded-For", "203.0.113.9, 198.51.100.4"}, true}, // the client wrote the first entry itself
	} {
		if res := fetch(t, "GET", base+"/.env", c.header...); res.isBait(e) != c.bait {
			t.Errorf("%v: bait %v, want %v", c.header, res.isBait(e), c.bait)
		}
	}
}

func TestClientIP(t *testing.T) {
	e := newEngine(t, Options{TrustProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	for _, c := range []struct{ peer, xff, want string }{
		{"192.0.2.1:5", "198.51.100.1", "192.0.2.1"},
		{"127.0.0.1:5", "198.51.100.1", "198.51.100.1"},
		{"[::1]:5", "198.51.100.1:4711", "198.51.100.1"},
		{"127.0.0.1:5", "6.6.6.6, 198.51.100.1, 10.1.2.3", "198.51.100.1"},
		{"127.0.0.1:5", "junk, 10.1.2.3", "10.1.2.3"},
		{"127.0.0.1:5", "", "127.0.0.1"},
		{"@", "2001:db8::1", "2001:db8::1"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.peer
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := e.clientIP(r).String(); got != c.want {
			t.Errorf("peer %s, forwarded %q: %s, want %s", c.peer, c.xff, got, c.want)
		}
	}
}

func TestVisitorsGetTheirOwnSecrets(t *testing.T) {
	e := newEngine(t, Options{})
	base := serve(t, e.Wrap(refuse(404)))
	env := func(ip string) string { return fetch(t, "GET", base+"/.env", "X-Forwarded-For", ip).body }
	a, b := env("198.51.100.1"), env("198.51.100.2")
	if a != env("198.51.100.1") {
		t.Error("one visitor got two versions of /.env")
	}
	value := func(body, name string) string {
		_, rest, _ := strings.Cut(body, "\n"+name+"=")
		line, _, _ := strings.Cut(rest, "\n")
		return line
	}
	for _, name := range []string{"DB_PASSWORD", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "APP_INSTANCE_ID"} {
		if x, y := value(a, name), value(b, name); x == "" || x == y {
			t.Errorf("%s: %q for one visitor, %q for another", name, x, y)
		}
	}
	// Characters 5 to 13 carry the account, which one deployment shares.
	if x, y := value(a, "AWS_ACCESS_KEY_ID"), value(b, "AWS_ACCESS_KEY_ID"); x[:12] != y[:12] {
		t.Errorf("AWS accounts differ: %s, %s", x, y)
	}
}

// A client-chosen host would plant somebody else's domain in the bait.
func TestRequestHostNeverReachesTheBait(t *testing.T) {
	e := newEngine(t, Options{})
	base := serve(t, e.Wrap(refuse(404, "Server", "Kestrel")))
	other := serve(t, e.Wrap(refuse(404)))
	for _, route := range e.Routes() {
		for _, b := range []string{base, other} {
			res := fetch(t, "GET", b+route.Path, "Host", "evil.test", "X-Forwarded-Host", "evil.test")
			if strings.Contains(res.body, "evil.test") || strings.Contains(fmt.Sprint(res.header), "evil.test") {
				t.Errorf("%s repeats the request's host", route.Path)
			}
		}
	}
}

func spaPage(path string) string {
	return "\n<!DOCTYPE html><html><head><title>Shop</title></head><body><div id=root></div>" +
		strings.Repeat("<!-- app -->", 100) + "<script>var path=" + fmt.Sprintf("%q", path) + "</script></body></html>"
}

func TestSinglePageAppFallback(t *testing.T) {
	var probes int
	var enc []string
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Path) == 33 {
			probes++
		}
		switch r.URL.Path {
		case "/config.json": // real, but badly typed
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, `{"real":true}`)
		case "/robots.txt": // a page, but not the fallback
			io.WriteString(w, "<!doctype html><title>Robots</title>")
		default:
			enc = append(enc, r.Header.Get("Accept-Encoding"))
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, spaPage(r.URL.Path))
		}
	})
	e := newEngine(t, Options{})
	base := serve(t, e.Wrap(app))
	for path, bait := range map[string]bool{
		"/openapi.json": true, "/.env": true, "/.git/config": true, "/backup.sql": true,
		"/metrics": false, "/env": false, "/actuator": false, "/config.json": false, "/robots.txt": false, "/products": false,
	} {
		if res := fetch(t, "GET", base+path, "Accept-Encoding", "gzip, br"); res.isBait(e) != bait {
			t.Errorf("%s: bait %v, want %v", path, res.isBait(e), bait)
		}
	}
	if res := fetch(t, "HEAD", base+"/openapi.json"); res.header.Get("Content-Type") != "text/html; charset=utf-8" {
		t.Errorf("HEAD was taken over: %v", res.header)
	}
	if probes != 1 {
		t.Errorf("asked for %d random paths, want 1", probes)
	}
}

// Real files at bait paths keep their compression and ranges. Only a single-page app,
// whose page must be recognized, is asked for whole answers, in gzip at most.
func TestRealFilesKeepEncodingAndRanges(t *testing.T) {
	const robots = "User-agent: *\nDisallow: /cart\n"
	for _, spa := range []bool{false, true} {
		app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, ctype := robots, "text/plain"
			if r.URL.Path != "/robots.txt" {
				if !spa {
					w.WriteHeader(404)
					return
				}
				body, ctype = spaPage(r.URL.Path), "text/html"
			}
			w.Header().Set("Content-Type", ctype)
			switch {
			case r.Header.Get("Range") != "":
				http.ServeContent(w, r, "", time.Time{}, strings.NewReader(body))
			case strings.Contains(r.Header.Get("Accept-Encoding"), "gzip"):
				w.Header().Set("Content-Encoding", "gzip")
				z := gzip.NewWriter(w)
				io.WriteString(z, body)
				z.Close()
			default:
				io.WriteString(w, body)
			}
		})
		e := newEngine(t, Options{})
		base := serve(t, e.Wrap(app))
		if res := fetch(t, "GET", base+"/robots.txt", "Accept-Encoding", "gzip, br"); res.status != 200 || res.header.Get("Content-Encoding") != "gzip" {
			t.Errorf("single-page app %v: %d, %v", spa, res.status, res.header)
		}
		if part := fetch(t, "GET", base+"/robots.txt", "Range", "bytes=0-9"); part.status != map[bool]int{false: 206, true: 200}[spa] {
			t.Errorf("single-page app %v: a range gets %d", spa, part.status)
		}
		if res := fetch(t, "GET", base+"/openapi.json", "Accept-Encoding", "gzip, br"); !res.isBait(e) {
			t.Errorf("single-page app %v: no bait, %d %v", spa, res.status, res.header)
		}
	}
}

func TestAcceptsGzip(t *testing.T) {
	for header, want := range map[string]bool{
		"gzip, deflate, br": true, "br;q=1, GZIP;q=0.5": true, "gzip;q=0": false, "gzip; q=0.0, br": false,
		"deflate, br": false, "": false, "x-gzip": false,
	} {
		if got := acceptsGzip([]string{header}); got != want {
			t.Errorf("%q: %v", header, got)
		}
	}
}

// A single-page app may load /config.json if there is one. What its own scripts ask,
// as the browser says, gets the application's answer.
func TestOwnScriptsGetNoBait(t *testing.T) {
	e := newEngine(t, Options{})
	base := serve(t, e.Wrap(refuse(404)))
	for _, c := range []struct {
		site, mode string
		bait       bool
	}{
		{"same-origin", "cors", false},
		{"same-site", "no-cors", false},
		{"same-origin", "navigate", true},
		{"none", "navigate", true},
		{"cross-site", "cors", true},
		{"", "", true},
	} {
		if res := fetch(t, "GET", base+"/config.json", "Sec-Fetch-Site", c.site, "Sec-Fetch-Mode", c.mode); res.isBait(e) != c.bait {
			t.Errorf("%s %s: bait %v", c.site, c.mode, res.isBait(e))
		}
	}
}

// A body that trickles in must not hold a connection for good.
func TestSlowBodyTimesOut(t *testing.T) {
	defer func(d time.Duration) { bodyTime = d }(bodyTime)
	bodyTime = 50 * time.Millisecond
	e := newEngine(t, Options{})
	conn, err := net.Dial("tcp", strings.TrimPrefix(serve(t, e.Wrap(refuse(404))), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST %s/exports HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n{", e.Mount())
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil {
		t.Errorf("no answer: %v", err)
	}
}

// An app that serves real pages but refuses unknown paths has no fallback.
func TestRealPageIsNotAFallback(t *testing.T) {
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Path) == 33 {
			w.WriteHeader(404)
		}
		io.WriteString(w, spaPage(r.URL.Path))
	})
	e := newEngine(t, Options{})
	if res := fetch(t, "GET", serve(t, e.Wrap(app))+"/openapi.json"); res.isBait(e) {
		t.Error("a real page was replaced")
	}
}

// proxied puts the wrapped engine in front of app the way the proxy mode does.
func proxied(t *testing.T, e *Engine, app http.HandlerFunc) string {
	t.Helper()
	u, _ := url.Parse(serve(t, app))
	return serve(t, e.Wrap(&httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) { pr.SetURL(u) }}))
}

func TestEarlyHintsReachTheClient(t *testing.T) {
	for _, status := range []int{200, 404} {
		e := newEngine(t, Options{})
		base := proxied(t, e, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Link", "</app.css>; rel=preload")
			w.WriteHeader(http.StatusEarlyHints)
			w.Header().Del("Link")
			w.Header().Set("X-App", "1")
			w.WriteHeader(status)
		})
		var hints textproto.MIMEHeader
		req, _ := http.NewRequest("GET", base+"/config.json", nil)
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
			Got1xxResponse: func(code int, h textproto.MIMEHeader) error { hints = h; return nil },
		}))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if hints.Get("Link") == "" || res.Header.Get("Link") != "" || res.Header.Get("X-App") != "1" {
			t.Errorf("%d: hints %v, final headers %v", status, hints, res.Header)
		}
		if bait := strings.Contains(string(body), "clientSecret"); res.StatusCode != 200 || bait != (status == 404) {
			t.Errorf("%d: got %d, bait %v", status, res.StatusCode, bait)
		}
	}
}

func TestTrailersSurvive(t *testing.T) {
	e := newEngine(t, Options{})
	base := proxied(t, e, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Sum")
		io.WriteString(w, "<html>report")
		w.Header().Set("X-Sum", "42")
		w.Header().Set(http.TrailerPrefix+"X-Late", "43")
	})
	res, err := http.Get(base + "/backup.sql")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if string(body) != "<html>report" || res.Trailer.Get("X-Sum") != "42" || res.Trailer.Get("X-Late") != "43" {
		t.Errorf("body %q, trailers %v", body, res.Trailer)
	}
}

func TestUpgradeSurvives(t *testing.T) {
	e := newEngine(t, Options{})
	base := proxied(t, e, func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		rw.Flush()
		line, _ := rw.ReadString('\n')
		rw.WriteString("echo " + line)
		rw.Flush()
	})
	conn, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET /config.json HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil || res.StatusCode != 101 {
		t.Fatalf("upgrade: %v %v", res, err)
	}
	io.WriteString(conn, "hello\n")
	if line, err := br.ReadString('\n'); line != "echo hello\n" {
		t.Errorf("tunnel answered %q, %v", line, err)
	}
}

func TestNewRejectsBadOptions(t *testing.T) {
	ok := Options{Secret: newSecret(), PublicURL: publicURL}
	for name, change := range map[string]func(*Options){
		"short secret":   func(o *Options) { o.Secret = o.Secret[:31] },
		"no public URL":  func(o *Options) { o.PublicURL = "" },
		"unknown family": func(o *Options) { o.Disable = []string{"envs"} },
		"bypass header":  func(o *Options) { o.BypassHeader = "X-Scan" },
		"miss status":    func(o *Options) { o.MissStatuses = []int{200} },
		"mount":          func(o *Options) { o.Mount = "ops/" },
	} {
		o := ok
		change(&o)
		if _, err := New(o); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
