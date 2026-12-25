package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Arastaci/botnip"
)

func newEngine(t *testing.T, o botnip.Options) *botnip.Engine {
	t.Helper()
	if o.Secret == nil {
		o.Secret = []byte(strings.Repeat("test", 8))
	}
	o.PublicURL = "https://shop.example.com"
	e, err := botnip.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func start(t *testing.T, h http.Handler) *url.URL {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	u, _ := url.Parse(s.URL)
	return u
}

func TestProxyForwarding(t *testing.T) {
	var got *http.Request
	app := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r }))
	e := newEngine(t, botnip.Options{TrustProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	proxy := newProxy(e, app)
	send := func(peer string) {
		r := httptest.NewRequest("GET", "http://shop.example.com/a%2Fb?x=1;y=%zz&z", nil)
		r.RemoteAddr = peer + ":4711"
		r.Header.Set("X-Forwarded-For", "198.51.100.1")
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("X-Forwarded-Host", "www.example.com")
		r.Header.Set("Forwarded", "proto=https")
		r.Header.Set("X-Real-Ip", "127.0.0.1")
		r.Header.Set("True-Client-Ip", "198.51.100.1")
		proxy.ServeHTTP(httptest.NewRecorder(), r)
	}
	check := func(peer, name, want string) {
		t.Helper()
		if v := got.Header.Get(name); v != want {
			t.Errorf("from %s: %s = %q, want %q", peer, name, v, want)
		}
	}
	for _, peer := range []string{"10.1.2.3", "127.0.0.1"} {
		send(peer)
		check(peer, "X-Forwarded-For", "198.51.100.1, "+peer)
		check(peer, "X-Forwarded-Proto", "https")
		check(peer, "X-Forwarded-Host", "www.example.com")
		check(peer, "Forwarded", "proto=https")
		check(peer, "X-Real-Ip", "127.0.0.1")
		check(peer, "True-Client-Ip", "198.51.100.1")
	}
	send("203.0.113.9")
	check("a stranger", "X-Forwarded-For", "203.0.113.9")
	check("a stranger", "X-Forwarded-Proto", "http")
	check("a stranger", "X-Forwarded-Host", "shop.example.com")
	check("a stranger", "Forwarded", "")
	check("a stranger", "X-Real-Ip", "203.0.113.9")
	check("a stranger", "True-Client-Ip", "")
	if got.Host != "shop.example.com" || got.RequestURI != "/a%2Fb?x=1;y=%zz&z" {
		t.Errorf("the application sees %s %s", got.Host, got.RequestURI)
	}
}

// Thousands of slow downloads must not hold a big buffer each.
func TestBigBuffersAreLimited(t *testing.T) {
	var b buffers
	for range 2 { // the second round finds them returned
		var held [][]byte
		big := 0
		for range bigBuffers + 50 {
			p := b.Get()
			if held = append(held, p); len(p) == bigBuffer {
				big++
			}
		}
		if big != bigBuffers {
			t.Errorf("%d big buffers handed out, want %d", big, bigBuffers)
		}
		for _, p := range held {
			b.Put(p)
		}
	}
}

func TestOnlyRunCreatesTheSecret(t *testing.T) {
	d := deployment{secretFile: filepath.Join(t.TempDir(), "botnip.key"), disable: "robots, sql,"}
	if _, err := d.options(false); err == nil || !strings.Contains(err.Error(), d.secretFile) {
		t.Fatalf("a missing key file gives %v", err)
	}
	made, err := d.options(true)
	if err != nil || len(made.Secret) != 32 || len(made.Disable) != 2 {
		t.Fatalf("%+v, %v", made, err)
	}
	if info, _ := os.Stat(d.secretFile); info.Mode().Perm() != 0o600 {
		t.Errorf("key file has mode %v", info.Mode())
	}
	for _, create := range []bool{true, false} {
		if again, err := d.options(create); err != nil || string(again.Secret) != string(made.Secret) {
			t.Errorf("reading the key back: %v", err)
		}
	}
	os.WriteFile(d.secretFile, []byte("not hex"), 0o600)
	if _, err := d.options(true); err == nil {
		t.Error("a damaged key file was accepted")
	}
}

func TestInspect(t *testing.T) {
	e := newEngine(t, botnip.Options{Mount: "/ops/api/v2"})
	page := "<!doctype html><title>Shop</title><div id=root></div>"
	for name, c := range map[string]struct {
		app        http.HandlerFunc
		fail       string
		fallback   bool
		fires      bool
		suppressed string
	}{
		"plain": {app: func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }, fires: true, suppressed: "dotnet"},
		"express": {app: func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Powered-By", "Express")
			w.WriteHeader(404)
		}, fires: true, suppressed: "actuator dotnet"},
		"spa":        {app: func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, page) }, fires: true, fallback: true, suppressed: "dotnet"},
		"login wall": {app: func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/login", 302) }, suppressed: "dotnet"},
		"always 200": {app: func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "{}") }, suppressed: "dotnet"},
		"rate limit": {app: func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(map[bool]int{true: 429, false: 404}[strings.HasPrefix(r.URL.Path, "/ops/")])
		}, fires: true, suppressed: "dotnet"},
		"refuses bots": {app: func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(map[bool]int{true: 403, false: 404}[strings.Contains(r.UserAgent(), "bot")])
		}, fires: true, suppressed: "dotnet"},
		"collision": {fail: "/ops/api/v2/users", app: func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(map[bool]int{true: 403, false: 404}[r.URL.Path == "/ops/api/v2/users"])
		}},
		"route for POST only": {fail: "/ops/api/v2/auth/token", app: func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(map[bool]int{true: 405, false: 404}[r.URL.Path == "/ops/api/v2/auth/token"])
		}},
		"collision in an spa": {fail: "/ops/api/v2/vault", app: func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/ops/api/v2/vault" {
				page := "{}"
				io.WriteString(w, page)
				return
			}
			io.WriteString(w, page)
		}},
	} {
		u := start(t, c.app)
		p, err := inspect(e, newProxy(e, u), u)
		if c.fail != "" {
			if err == nil || !strings.Contains(err.Error(), c.fail) || !strings.Contains(err.Error(), "-mount") {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err != nil || p.Fallback != c.fallback || p.Fires != c.fires || strings.Join(p.Suppressed, " ") != c.suppressed {
			t.Errorf("%s: %+v, %v", name, p, err)
		}
	}
	if p, err := inspect(e, nil, &url.URL{Scheme: "http", Host: "127.0.0.1:1"}); p != nil || err != nil {
		t.Errorf("an unreachable application: %v, %v", p, err)
	}
}

func TestStartupHint(t *testing.T) {
	for status, want := range map[int]string{302: "add -miss 404,410,302", 503: "start it first", 429: "start it first", 200: "no page"} {
		if got := whyNot(&botnip.Probe{Unknown: status}, "404,410"); !strings.Contains(got, want) || status != 302 && strings.Contains(got, "-miss") {
			t.Errorf("%d: %s", status, got)
		}
	}
}

// A location of ours overrides the operator's access rules for its path. So it may only
// claim files that are never public, and may lead nowhere but to botnip.
func TestNginxCannotExposeAnything(t *testing.T) {
	e := newEngine(t, botnip.Options{Mount: "/ops/api/v2"})
	var out strings.Builder
	if err := printSnippet(&out, e, "127.0.0.1:8099"); err != nil {
		t.Fatal(err)
	}
	var claimed []string
	for _, m := range regexp.MustCompile(`(?m)^location (= |\^~ )?(\S+) \{(.*)$`).FindAllStringSubmatch(out.String(), -1) {
		if strings.HasPrefix(m[2], "@") {
			continue
		}
		claimed = append(claimed, m[2])
		if m[1] == "" || m[3] != " recursive_error_pages on; error_page 404 = @botnip; return 404; }" {
			t.Errorf("%s", m[0])
		}
	}
	var want []string
	for _, r := range e.Routes() {
		if r.Family == "env" || r.Family == "git" || r.Family == "sql" {
			want = append(want, r.Path)
		}
	}
	if want = append(want, e.Mount(), e.Mount()+"/"); !slices.Equal(claimed, want) {
		t.Errorf("claims %q, want %q", claimed, want)
	}
	if n := strings.Count(out.String(), "proxy_pass"); n != 1 || regexp.MustCompile(`try_files|root|alias`).MatchString(out.String()) {
		t.Errorf("asks somebody else:\n%s", out.String())
	}
}

// botnip's own checks must not look as if they came from the application's host, which
// many applications trust with more.
func TestChecksComeFromNobody(t *testing.T) {
	var from []string
	app := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		from = append(from, r.Header.Get("X-Forwarded-For")+" "+r.Header.Get("X-Real-Ip")+" "+r.Header.Get("X-Forwarded-Proto"))
		w.WriteHeader(404)
	}))
	e := newEngine(t, botnip.Options{})
	e.Probe(newProxy(e, app))
	if len(from) == 0 || slices.ContainsFunc(from, func(s string) bool { return s != "192.0.2.1 192.0.2.1 https" }) {
		t.Errorf("%q", from)
	}
}

// nginx on another host passes on client addresses that are not believed: then every
// visitor looks like one. That must not go unnoticed.
func TestUntrustedNginxIsReported(t *testing.T) {
	var out strings.Builder
	e := newEngine(t, botnip.Options{})
	h := warnUntrusted(e, http.HandlerFunc(sidecar), &out)
	for _, c := range []struct{ peer, forwarded string }{
		{"127.0.0.1:1", "198.51.100.1"}, {"10.0.0.5:1", ""}, {"10.0.0.5:1", "198.51.100.1"}, {"10.0.0.6:1", "198.51.100.2"},
	} {
		r := httptest.NewRequest("GET", "/.env", nil)
		r.RemoteAddr = c.peer
		if c.forwarded != "" {
			r.Header.Set("X-Forwarded-For", c.forwarded)
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	if want := "botnip: warning: 10.0.0.5 passes on client addresses but is not trusted, so all visitors look like one; add -trust-proxy 10.0.0.5\n"; out.String() != want {
		t.Errorf("%q", out.String())
	}
}

// Many applications answer only for their own name, or redirect plain HTTP.
func TestNginxAsksUnderThePublicName(t *testing.T) {
	app := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Host != "shop.example.com" || r.Header.Get("X-Forwarded-Proto") != "https":
			w.WriteHeader(400)
		case r.URL.Path == "/ops/api/v2/users":
			io.WriteString(w, "[]")
		default:
			w.WriteHeader(404)
		}
	}))
	key := filepath.Join(t.TempDir(), "botnip.key")
	os.WriteFile(key, []byte(strings.Repeat("ab", 32)), 0o600)
	args := []string{"-secret-file", key, "-mount", "/ops/api/v2", "-upstream", app.String()}
	if code, err := nginx(args); code != 2 || err == nil {
		t.Errorf("without -public-url: %d, %v", code, err)
	}
	if code, err := nginx(append(args, "-public-url", "https://shop.example.com")); code != 1 || err == nil || !strings.Contains(err.Error(), "/ops/api/v2/users") {
		t.Errorf("%d, %v", code, err)
	}
}

// After a collision the API's paths prove nothing unless the log shows that the reporter
// was served bait there.
func TestVerifyReadsCollisions(t *testing.T) {
	dir := t.TempDir()
	secret := bytes.Repeat([]byte{0xab}, 32)
	key := filepath.Join(dir, "botnip.key")
	os.WriteFile(key, []byte(hex.EncodeToString(secret)), 0o600)
	e := newEngine(t, botnip.Options{Secret: secret, Mount: "/ops/api/v2"})
	env := httptest.NewRecorder()
	e.Wrap(http.NotFoundHandler()).ServeHTTP(env, httptest.NewRequest("GET", "/.env", nil))
	report := filepath.Join(dir, "report.md")
	os.WriteFile(report, []byte(env.Body.String()+"\nGET /ops/api/v2/vault returns every key"), 0o600)
	sid := e.Verify(env.Body.Bytes(), nil).Findings[0].SID
	served := []botnip.Event{{SID: sid, Path: "/.env", Route: "/.env", Status: 200}}
	api := []botnip.Event{{SID: sid, Path: "/ops/api/v2", Route: "unknown", Status: 404}, {SID: sid, Path: "/ops/api/v2/vault?x=1", Route: "GET /vault", Status: 401}}
	collision := botnip.Event{SID: "0000beef", Path: "/ops/api/v2/orders", Route: botnip.RouteCollision, Status: 200}
	for _, c := range []struct {
		events []botnip.Event
		want   int
	}{
		{nil, 10},
		{served, 10},
		{append(served, collision), 11},
		{append(append(served, api...), collision), 10},
	} {
		args := []string{"-secret-file", key, "-mount", "/ops/api/v2", "-public-url", "https://shop.example.com"}
		if c.events != nil {
			var log []byte
			for _, ev := range c.events {
				line, _ := json.Marshal(ev)
				log = append(append(log, line...), '\n')
			}
			name := filepath.Join(t.TempDir(), "events.jsonl")
			os.WriteFile(name, log, 0o600)
			args = append(args, "-events", name)
		}
		if code, err := verify(append(args, report)); code != c.want || err != nil {
			t.Errorf("events %+v: exit %d, %v; want %d", c.events, code, err, c.want)
		}
	}
}

// A report is written by a stranger; its escape sequences must not reach the terminal.
func TestReportTextIsSafeToPrint(t *testing.T) {
	var out strings.Builder
	printReport(&out, botnip.Report{Verdict: botnip.ProvenMixed, Review: []string{"/a\x1b[2J\x1b]0;x\x07b"}}, false, nil)
	if !strings.Contains(out.String(), "\n  /a[2J]0;xb\n") || strings.ContainsAny(out.String(), "\x1b\x07") {
		t.Errorf("%q", out.String())
	}
}

func TestParsePrefixes(t *testing.T) {
	got, err := parsePrefixes("192.0.2.7, 10.1.2.3/8,2001:db8::1/32,")
	if err != nil || len(got) != 3 || got[0].String() != "192.0.2.7/32" || got[1].String() != "10.0.0.0/8" || got[2].String() != "2001:db8::/32" {
		t.Errorf("%v, %v", got, err)
	}
	if _, err := parsePrefixes("10.0.0.0/8,office"); err == nil {
		t.Error("a name was accepted as a network")
	}
}
