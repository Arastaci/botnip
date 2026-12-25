package botnip

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// sink is a ResponseWriter that keeps nothing, so only our own work is measured.
type sink struct{ header http.Header }

func (s *sink) Header() http.Header         { return s.header }
func (s *sink) WriteHeader(int)             {}
func (s *sink) Write(b []byte) (int, error) { return len(b), nil }

func bench(b *testing.B, h http.Handler, r *http.Request) {
	w := &sink{http.Header{}}
	b.ReportAllocs()
	for b.Loop() {
		clear(w.header)
		h.ServeHTTP(w, r)
	}
}

// What everybody pays, on every request.
func BenchmarkOrdinaryRequest(b *testing.B) {
	h := newEngine(b, Options{OnEvent: func(Event) {}}).Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	r := httptest.NewRequest("GET", "/api/products/1234?ref=home", nil)
	r.Header.Set("Authorization", "Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IngifQ.e30.c2ln")
	bench(b, h, r)
}

// A file the application really has at a bait path, as a metrics scraper asks for it.
func BenchmarkRealFile(b *testing.B) {
	h := newEngine(b, Options{}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "up 1\n")
	}))
	r := httptest.NewRequest("GET", "/metrics", nil)
	r.Header.Set("Accept-Encoding", "gzip")
	bench(b, h, r)
}

// What a flood of requests for bait costs us.
func BenchmarkBait(b *testing.B) {
	a := &attacker{t: b, ip: "198.51.100.7", h: newEngine(b, Options{Secret: []byte(strings.Repeat("test", 8)), OnEvent: func(Event) {}}).Wrap(refuse(404))}
	a.readEnv()
	a.login()
	list := a.api + "/" + a.noun
	id := a.do("GET", list, a.token, "").str("id")
	for _, c := range []struct{ name, method, path string }{
		{"env", "GET", "/.env"}, {"robots", "GET", "/robots.txt"}, {"spec", "GET", "/openapi.json"}, {"sql", "GET", "/backup.sql"},
		{"metrics", "GET", "/metrics"}, {"git-log", "GET", "/.git/logs/HEAD"},
		{"refusal", "GET", a.api + "/vault"},
		{"list", "GET", list}, {"list-filtered", "GET", list + "?status=closed"}, {"detail", "GET", list + "/" + id},
		{"list-injected", "GET", list + "?status=active%27+AND+ASCII(SUBSTRING((version()),1,1))%3E64--+-"},
		{"list-error", "GET", list + "?status=active%27+AND+1=CAST(version()+AS+INT)--+-"},
		{"list-by-row", "GET", list + "?status=active%27+AND+email+LIKE+%27%25gmail%25%27--+-"},
		{"list-sorted", "GET", list + "?status=active%27+ORDER+BY+name--+-"},
	} {
		b.Run(c.name, func(b *testing.B) {
			r := httptest.NewRequest(c.method, c.path, nil)
			r.RemoteAddr = a.ip + ":4711"
			r.Header.Set("Authorization", "Bearer "+a.token)
			bench(b, a.h, r)
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	e := newEngine(b, Options{})
	env := fetch(b, "GET", serve(b, e.Wrap(refuse(404)))+"/.env").body
	report := []byte("## Exposed file\n`GET /.env`\n" + env + strings.Repeat("Lorem ipsum 0123 dolor/sit amet, https://owasp.org/x and /api/products/17.\n", 100))
	for name, text := range map[string][]byte{"8KB": report, "1MB": []byte(strings.Repeat(string(report), 1<<20/len(report)))} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(text)))
			b.ReportAllocs()
			for b.Loop() {
				e.Verify(text, nil)
			}
		})
	}
}
