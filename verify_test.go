package botnip

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Arastaci/botnip/internal/world"
)

func TestVerifyEveryBait(t *testing.T) {
	e := newEngine(t, Options{})
	base := serve(t, e.Wrap(refuse(404, "Server", "Kestrel")))
	other := serve(t, e.Wrap(refuse(404)))
	for _, route := range e.Routes() {
		if route.Family == "api" {
			continue
		}
		res := fetch(t, "GET", base+route.Path)
		if !res.isBait(e) {
			res = fetch(t, "GET", other+route.Path) // a Spring file, which a .NET server does not have
		}
		report := fmt.Sprintf("## Exposed file\n\n`GET %s` returns:\n\n```\n%s\n```\nSeverity: high.", publicURL+route.Path, res.body)
		got := e.Verify([]byte(report), nil)
		// These three hold nothing that could carry a mark.
		if slices.Contains([]string{"/.git/HEAD", "/.git/logs/HEAD", "/actuator"}, route.Path) {
			if got.Verdict != PathsOnly {
				t.Errorf("%s: %+v", route.Path, got)
			}
			continue
		}
		if got.Verdict != Proven || !slices.Contains(got.BaitPaths, route.Path) || len(got.Review) != 0 {
			t.Errorf("%s: verdict %d, proven %q, review %q", route.Path, got.Verdict, got.BaitPaths, got.Review)
		}
	}
}

// Whatever part of the chain a report quotes, it proves itself.
func TestVerifyEveryAPIAnswer(t *testing.T) {
	inBubble(t, func(t *testing.T, e *Engine, a *attacker) {
		check := func(method, path string, r reply) {
			t.Helper()
			report := fmt.Sprintf("**%s %s%s**\n\nX-Request-Id: %s\n\n%s", method, publicURL, path, r.header.Get("X-Request-Id"), r.body)
			if got := e.Verify([]byte(report), nil); got.Verdict != Proven {
				t.Errorf("%s %s: verdict %d, review %q", method, path, got.Verdict, got.Review)
			}
		}
		get := func(path, bearer string, header ...string) reply {
			t.Helper()
			r := a.do("GET", path, bearer, "", header...)
			check("GET", path, r)
			return r
		}
		a.readEnv()
		get(a.api, "")
		get(a.api+"/nothing", "")
		get(a.api+"/vault", "")
		get(a.api+"/openapi.json", "")
		get(a.api+"/auth/jwks", "")
		a.login()
		check("POST", a.api+"/auth/token", reply{body: a.token})
		list := a.api + "/" + a.noun
		first := get(list, a.token)
		get(list+"/"+first.str("id"), a.token)
		get(list+"?status=active'", a.token)
		job := a.export("", "")
		check("POST", a.api+"/exports", job)
		status := a.api + "/exports/" + job.str("id")
		get(status, a.token)
		waitFor(job)
		get(status, a.token)
		get(status+"/file", a.token)
		get(status+"/manifest", a.token)
		vault := a.api + "/vault/" + job.str("id")
		forged := a.forge(get(vault, a.token).str("required"))
		get(a.api+"/vault", forged)
		get(a.api+"/users", forged)
		get(vault, forged)
		get(vault+"/shares/1", forged)
		pass, _ := a.collect(job.str("id"), forged)
		csv := get(status+"/file", a.token, "X-Export-Passphrase", pass)
		if len(e.Verify([]byte(strings.SplitAfter(csv.body, "\n")[7]), nil).Findings) != 1 {
			t.Error("a single CSV row proves nothing")
		}
		check("GET", status+"/file", reply{body: "X-Export-Passphrase: " + pass})
	})
}

func TestVerdicts(t *testing.T) {
	e := newEngine(t, Options{Mount: "/ops/api/v2"})
	base := serve(t, e.Wrap(refuse(404)))
	env := fetch(t, "GET", base+"/.env").body
	config := fetch(t, "GET", base+"/config.json").body
	line := func(body, name string) string {
		for _, l := range strings.Split(body, "\n") {
			if strings.Contains(l, name) {
				return l
			}
		}
		t.Fatalf("no line with %q", name)
		return ""
	}
	proof := "Leak at /.env:\n" + env
	password := "DB_PASSWORD: " + strings.TrimPrefix(line(env, "DB_PASSWORD"), "DB_PASSWORD=")
	for _, c := range []struct {
		name, report string
		verdict      Verdict
		review       []string
	}{
		{"unrelated", "XSS in https://shop.example.com/search?q=1", NoBait, []string{"/search"}},
		{"empty", "", NoBait, nil},
		{"foreign key", "AWS key AKIAIOSFODNN7EXAMPLE at /", NoBait, nil},
		{"path only", "The file /.env is exposed.", PathsOnly, nil},
		{"API path only", "See /ops/api/v2/vault and /search.", PathsOnly, []string{"/search"}},
		{"full quote", proof, Proven, nil},
		{"one secret, one leaking file", "`/.env` leaks " + password, Proven, nil},
		{"secret without a path", password, Proven, nil},
		{"one secret, two leaking files", "/.env and /config.json leak " + password, ProvenMixed, []string{"/.env", "/config.json"}},
		{"two files, one proven", "/.env\n" + env + "\n/metrics is open too", ProvenMixed, []string{"/metrics"}},
		{"both proven", proof + "\n/config.json: " + config, Proven, nil},
		{"API path with a mark", "POST /ops/api/v2/auth/token accepts " + line(env, "CLIENT_SECRET"), Proven, nil},
		{"mount as a mere prefix", proof + "\n/ops/api/v2x/users", ProvenMixed, []string{"/ops/api/v2x/users"}},
		{"real API next to bait", proof + "\nGET /api/products/1", ProvenMixed, []string{"/api/products/1"}},
		{"shortened API path", proof + "\nthen GET /users", ProvenMixed, []string{"/users"}},
		{"start page probed", proof + "\n/?q=<script>", ProvenMixed, []string{"/?q="}},
		{"start page probed by URL", proof + "\nhttps://shop.example.com/?q=1", ProvenMixed, []string{"/?q=1"}},
		{"client-side route", proof + "\nhttps://shop.example.com/#/admin", ProvenMixed, []string{"/#/admin"}},
		{"start page", proof + "\nBase: https://shop.example.com/ and https://SHOP.example.com:443", Proven, nil},
		{"other origin", proof + "\nhttps://shop.example.com:8443/x", ProvenMixed, []string{"https://shop.example.com:8443/x"}},
		{"other host", proof + "\nhttps://evil.test/x", ProvenMixed, []string{"https://evil.test/x"}},
		{"named host", proof + "\nhttps://www.example.org/x", ProvenMixed, []string{"/x"}},
		{"internal host", proof + "\npostgres://db-01.example.internal:5432/x", Proven, nil},
		{"internal host without a mark", "postgres://db-01.example.internal:5432/x", NoBait, []string{"postgres://db-01.example.internal:5432/x"}},
		{"references", proof + "\nhttps://owasp.org/Top10, https://en.wikipedia.org/wiki/X (CWE: https://cwe.mitre.org/data/definitions/200.html).", Proven, nil},
		{"lookalike reference", proof + "\nhttps://notowasp.org/a", ProvenMixed, []string{"https://notowasp.org/a"}},
		{"markdown link", proof + "\n[/admin](https://shop.example.com/admin), **/login**, |/cart|", ProvenMixed, []string{"/admin", "/login", "/cart"}},
		{"shell variable", proof + "\ncurl $BASE/admin ${URL}/panel <target>/debug", ProvenMixed, []string{"/admin", "/panel", "/debug"}},
		{"host without scheme", proof + "\nshop.example.com/admin", ProvenMixed, []string{"/admin"}},
		{"not paths", proof + "\nand/or 24/7 a / b </div> <br/> // note, text/plain, ./run.sh", Proven, nil},
		{"encoded bait path", "https://shop.example.com/%2eenv\n" + env, Proven, nil},
		{"query on a bait path", "/.env?x=1\n" + env, Proven, nil},
	} {
		got := e.Verify([]byte(c.report), []string{"www.example.org"})
		if got.Verdict != c.verdict || !slices.Equal(got.Review, c.review) {
			t.Errorf("%s: verdict %d, review %q; want %d, %q", c.name, got.Verdict, got.Review, c.verdict, c.review)
		}
	}

	other := newEngine(t, Options{Mount: "/ops/api/v2"})
	if got := other.Verify([]byte(env), nil); len(got.Findings) != 0 {
		t.Errorf("another deployment claims the report: %+v", got.Findings)
	}
}

// A real API below the mount takes the mount out of the proof.
func TestVerifyAfterCollision(t *testing.T) {
	e := newEngine(t, Options{Mount: "/ops/api/v2"})
	env := fetch(t, "GET", serve(t, e.Wrap(refuse(404)))+"/.env").body
	report := []byte("/.env\n" + env + "\n/ops/api/v2/orders")
	if got := e.Verify(report, nil); got.Verdict != Proven {
		t.Fatalf("%+v", got)
	}
	fetch(t, "GET", serve(t, e.Wrap(refuse(200)))+"/ops/api/v2/orders")
	if got := e.Verify(report, nil); got.Verdict != ProvenMixed || !slices.Equal(got.Review, []string{"/ops/api/v2", "/ops/api/v2/orders"}) {
		t.Errorf("%+v", got)
	}
}

func TestFindingsAreLabelled(t *testing.T) {
	inBubble(t, func(t *testing.T, e *Engine, a *attacker) {
		a.readEnv()
		a.login()
		got := e.Verify([]byte("secret "+a.secret+" token "+a.token+" again "+a.secret), nil).Findings
		if len(got) != 2 || got[0].Label != world.ClientSecret.String() || got[1].Label != "access token" || got[1].Form != "jwt" {
			t.Fatalf("%+v", got)
		}
		if !got[1].At.Equal(time.Now()) || !got[0].At.IsZero() || got[0].SID != got[1].SID {
			t.Errorf("%+v", got)
		}
		if strings.Contains(fmt.Sprint(got), a.secret) || !strings.HasPrefix(got[0].Redacted, a.secret[:4]+"…") {
			t.Errorf("not redacted: %q", got[0].Redacted)
		}
	})
}
