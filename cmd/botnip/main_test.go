package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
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
	}
	send("203.0.113.9")
	check("a stranger", "X-Forwarded-For", "203.0.113.9")
	check("a stranger", "X-Forwarded-Proto", "http")
	check("a stranger", "X-Forwarded-Host", "shop.example.com")
	check("a stranger", "Forwarded", "")
	if got.Host != "shop.example.com" || got.RequestURI != "/a%2Fb?x=1;y=%zz&z" {
		t.Errorf("the application sees %s %s", got.Host, got.RequestURI)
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
		"refuses bots": {app: func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(map[bool]int{true: 403, false: 404}[strings.Contains(r.UserAgent(), "bot")])
		}, fires: true, suppressed: "dotnet"},
		"collision": {fail: "/ops/api/v2/users", app: func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(map[bool]int{true: 403, false: 404}[r.URL.Path == "/ops/api/v2/users"])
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
		p, err := inspect(e, newProxy(e, u), u, "404,410")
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
	if p, err := inspect(e, nil, &url.URL{Scheme: "http", Host: "127.0.0.1:1"}, ""); p != nil || err != nil {
		t.Errorf("an unreachable application: %v, %v", p, err)
	}
}

func TestNginxLocations(t *testing.T) {
	e := newEngine(t, botnip.Options{Mount: "/ops/api.v2"})
	got := locations(e, []string{"actuator", "dotnet"}, []int{404, 410})
	if len(got) != 3 || got[0].Errors != "403 404 410" || got[1].Errors != "404 410" || got[2].Errors != "404 405 410" {
		t.Fatalf("%+v", got)
	}
	for _, r := range e.Routes() {
		matches := 0
		for _, l := range got {
			if regexp.MustCompile(l.Match).MatchString(r.Path) {
				matches++
			}
		}
		if want := map[bool]int{true: 0, false: 1}[r.Family == "actuator" || r.Family == "dotnet"]; matches != want {
			t.Errorf("%s matches %d locations, want %d", r.Path, matches, want)
		}
	}
	for _, path := range []string{"/", "/xenv", "/.envx", "/ops/apiXv2/users", "/ops/api.v2x"} {
		for _, l := range got {
			if regexp.MustCompile(l.Match).MatchString(path) {
				t.Errorf("%s matches %s", path, l.Match)
			}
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
