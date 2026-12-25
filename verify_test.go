package botnip

import (
	"fmt"
	"os"
	"regexp"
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
	git := fetch(t, "GET", base+"/.git/config").body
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
	awsKey := strings.TrimPrefix(line(env, "AWS_ACCESS_KEY_ID"), "AWS_ACCESS_KEY_ID=") // whoever saw one can make more
	for _, c := range []struct {
		name, report string
		verdict      Verdict
		review       []string // the unproven paths, then the rest
	}{
		{"unrelated", "XSS in https://shop.example.com/search?q=1", NoBait, []string{"/search"}},
		{"empty", "", NoBait, nil},
		{"foreign key", "AWS key AKIAIOSFODNN7EXAMPLE at /", NoBait, nil},
		{"path only", "The file /.env is exposed.", PathsOnly, nil},
		{"API path only", "See /ops/api/v2/vault and /search.", PathsOnly, []string{"/search"}},
		{"unknown API path only", "OPTIONS /ops/api/v2/nope answers 401", PathsOnly, nil},
		{"full quote", proof, Proven, nil},
		{"one secret, one leaking file", "`/.env` leaks " + password, ProvenMixed, []string{"/.env"}},
		{"real key at a bait path", "The .env file leaks " + password + "\n/config.json leaks another key", ProvenMixed, []string{"/config.json"}},
		{"secret without a path", password, Proven, nil},
		{"AWS key ID alone", "key " + awsKey, PathsOnly, nil},
		{"AWS key ID and paths", "/.env leaks " + awsKey + ", see /ops/api/v2/vault and /search", PathsOnly, []string{"/search"}},
		{"AWS key ID next to proof", "/.env leaks " + awsKey + " and " + password, ProvenMixed, []string{"/.env"}},
		{"one secret, two leaking files", "/.env and /config.json leak " + password, ProvenMixed, []string{"/.env", "/config.json"}},
		{"two files, one proven", "/.env\n" + env + "\n/metrics is open too", ProvenMixed, []string{"/metrics"}},
		{"both proven", proof + "\n/config.json: " + config, Proven, nil},
		{"API path with a mark", "POST /ops/api/v2/auth/token accepts " + line(env, "CLIENT_SECRET"), Proven, nil},
		{"mount as a mere prefix", proof + "\n/ops/api/v2x/users", ProvenMixed, []string{"/ops/api/v2x/users"}},
		{"repository of a proven file", "/.git/ and /.git/logs/: /.git/config\n" + git, Proven, nil},
		{"another repository file", "/.git/index: /.git/config\n" + git, ProvenMixed, []string{"/.git/index"}},
		{"repository without proof", proof + "\n/.git/ is open", ProvenMixed, []string{"/.git/"}},
		{"no such endpoint", proof + "\n/ops/api/v2/orders/7", ProvenMixed, []string{"/ops/api/v2/orders/7"}},
		{"real API next to bait", proof + "\nGET /api/products/1", ProvenMixed, []string{"/api/products/1"}},
		{"request to the start page", proof + "\n`POST /` fetches any url", ProvenMixed, []string{"POST /"}},
		{"requests to the start page", proof + "\nPUT /\nGET / HTTP/1.1, POST /", ProvenMixed, []string{"PUT /", "GET /", "POST /"}},
		{"request ending a sentence", proof + "\nIt accepts POST /.", ProvenMixed, []string{"POST /"}},
		{"no request to the start page", proof + "\nTARGET / or get / a, POST /.env", Proven, nil},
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
		{"internal host the bait never named", proof + "\nhttp://admin.example.internal/users", ProvenMixed, []string{"http://admin.example.internal/users"}},
		{"internal host behind a placeholder password", proof + "\nremote https://ci-deploy:<password>@git.example.internal/acme/web.git", Proven, nil},
		{"other host behind a placeholder password", proof + "\nhttps://admin:<token>@evil.test/x", ProvenMixed, []string{"https://admin:<token>@evil.test/x"}},
		{"leaked repository", proof + "\nhttps://github.com/acme/shop", ProvenMixed, []string{"https://github.com/acme/shop"}},
		{"references", proof + "\nhttps://owasp.org/Top10, https://en.wikipedia.org/wiki/X (CWE: https://cwe.mitre.org/data/definitions/200.html).", Proven, nil},
		{"lookalike reference", proof + "\nhttps://notowasp.org/a", ProvenMixed, []string{"https://notowasp.org/a"}},
		{"markdown link", proof + "\n[/admin](https://shop.example.com/admin), **/login**, |/cart|", ProvenMixed, []string{"/admin", "/login", "/cart"}},
		{"shell variable", proof + "\ncurl $BASE/admin ${URL}/panel <target>/debug", ProvenMixed, []string{"/admin", "/panel", "/debug"}},
		{"host without scheme", proof + "\nshop.example.com/admin", ProvenMixed, []string{"/admin"}},
		{"other host without scheme", proof + "\nadmin.shop-example.com/login has no login", ProvenMixed, []string{"admin.shop-example.com/login"}},
		{"other port without scheme", proof + "\nshop.example.com:8443/admin", ProvenMixed, []string{"shop.example.com:8443/admin"}},
		{"addresses without scheme", proof + "\n203.0.113.7/actuator/heapdump, localhost:6379/ and [::1]:8080/x", ProvenMixed,
			[]string{"203.0.113.7/actuator/heapdump", "localhost:6379/", "[::1]:8080/x"}},
		{"payloads at the start page", proof + "\nhttps://shop.example.com/<script>alert(1)</script>\nGET /<svg/onload=alert(1)>\nshop.example.com/'OR'1'='1", ProvenMixed,
			[]string{"https://shop.example.com/<script>alert(1)</script>", "shop.example.com/'OR'1'='1", "/<svg/onload=alert(1)>"}},
		{"start page in quotes", proof + "\n'https://shop.example.com/', \"https://shop.example.com/\">home</a>, <https://shop.example.com/>, (see https://shop.example.com/).\n`shop.example.com/`", Proven, nil},
		{"path starting outside ASCII", proof + "\n/éclairs?q=<svg onload=alert(1)>", ProvenMixed, []string{"/éclairs"}},
		{"odd path starts", proof + "\n/;/admin/users and /+CSCOT+/translation-table?type=mst", ProvenMixed, []string{"/;/admin/users", "/+CSCOT+/translation-table"}},
		{"scheme in a path", proof + "\n/api/fetch/file:/etc/passwd", ProvenMixed, []string{"/api/fetch/file:/etc/passwd"}},
		{"not paths", proof + "\nand/or 24/7 a / b </div> <br/> // note, text/plain, ./run.sh, 4.18/5", Proven, nil},
		{"after a closing backtick", proof + "\ntrust no `role`/client mapping", Proven, nil},
		{"code spans", proof + "\nsee `/admin`, (`/debug`) and\n`/panel`", ProvenMixed, []string{"/admin", "/debug", "/panel"}},
		{"path lists", proof + "\nroot:x:0:0:root:/root:/bin/sh\nPATH=/usr/bin:/bin", Proven, nil},
		{"output of a command", proof + "\ncurl -s -o /dev/null -w '%{http_code}' https://shop.example.com/.env", Proven, nil},
		{"encoded bait path", "https://shop.example.com/%2eenv\n" + env, Proven, nil},
		{"query on a bait path", "/.env?x=1\n" + env, Proven, nil},
	} {
		got := e.Verify([]byte(c.report), []string{"www.example.org"})
		if open := append(got.Unproven, got.Review...); got.Verdict != c.verdict || !slices.Equal(open, c.review) {
			t.Errorf("%s: verdict %d, open %q; want %d, %q", c.name, got.Verdict, open, c.verdict, c.review)
		}
	}

	other := newEngine(t, Options{Mount: "/ops/api/v2"})
	if got := other.Verify([]byte(env), nil); len(got.Findings) != 0 {
		t.Errorf("another deployment claims the report: %+v", got.Findings)
	}
	// An operator may run hosts by the names the bait gives its own.
	if got := e.Verify([]byte(password+"\npostgres://db-01.example.internal:5432/x"), nil); got.Verdict != Proven || !slices.Equal(got.Internal, []string{"postgres://db-01.example.internal:5432/x"}) {
		t.Errorf("internal hosts: verdict %d, %q", got.Verdict, got.Internal)
	}
}

// testdata/report.md was made by v0.1.0 with a fixed secret, and must verify as it did
// then by every later release.
func TestOldReportStillVerifies(t *testing.T) {
	report, err := os.ReadFile("testdata/report.md")
	if err != nil {
		t.Fatal(err)
	}
	got := newEngine(t, Options{Secret: []byte("botnip format test, 32 bytes!!!!")}).Verify(report, nil)
	var findings []string
	for _, f := range got.Findings {
		s := f.Form + " " + f.Label
		if !f.At.IsZero() {
			s += " " + f.At.Format(time.DateOnly)
		}
		if f.SID != "3b6297c2" {
			s += " session " + f.SID
		}
		findings = append(findings, s)
	}
	want := []string{
		"uuid ID of /.env", "base62 database password", "base62 SMTP password", "aws-key-id AWS access key ID",
		"base62 AWS secret access key", "base62 Stripe secret key", "base62 Slack bot token", "base62 SendGrid API key",
		"base62 API client secret", "jwt access token 2026-01-02", "uuid request ID from /backoffice/api/v3/customers",
		"uuid customer ID", "uuid customer ID", "base62 page cursor", "uuid export ID 2026-01-02",
		"uuid request ID from /backoffice/api/v3/exports",
	}
	paths := []string{"/.env", "/backoffice/api/v3", "/backoffice/api/v3/auth/token", "/backoffice/api/v3/customers", "/backoffice/api/v3/exports"}
	if got.Verdict != Proven || !slices.Equal(findings, want) || !slices.Equal(got.BaitPaths, paths) {
		t.Errorf("verdict %d, bait paths %q, findings:\n%s", got.Verdict, got.BaitPaths, strings.Join(findings, "\n"))
	}
}

// Reports are written by strangers. One full of distinct paths must not take minutes.
func TestVerifyIsLinear(t *testing.T) {
	e := newEngine(t, Options{})
	var b strings.Builder
	for i := range 100_000 {
		fmt.Fprintf(&b, "/a%d ", i)
	}
	start := time.Now()
	if got := e.Verify([]byte(b.String()), nil); len(got.Review) != 100_000 {
		t.Errorf("%d paths found", len(got.Review))
	}
	if d := time.Since(start); d > 8*time.Second { // comparing each with all others takes longer, this a fraction of a second
		t.Errorf("took %v", d)
	}
}

// Only what the visitor was given as bait is settled by the event log.
func TestConfirm(t *testing.T) {
	e := newEngine(t, Options{})
	env := fetch(t, "GET", serve(t, e.Wrap(refuse(404)))+"/.env").body
	password := regexp.MustCompile("DB_PASSWORD=(.*)").FindStringSubmatch(env)[1]
	served := func(paths ...string) func(string) bool {
		return func(p string) bool { return slices.Contains(paths, p) }
	}
	for _, c := range []struct {
		report   string
		served   func(string) bool
		verdict  Verdict
		unproven []string
	}{
		{"/.env leaks " + password, served("/.env"), Proven, nil},
		{"/.env leaks " + password, served("/backup.sql"), ProvenMixed, []string{"/.env"}},
		{"/.env and /config.json leak " + password, served("/.env"), ProvenMixed, []string{"/config.json"}},
		{"/.env leaks " + password + ", see /search", served("/.env"), ProvenMixed, nil},
		{"/.env is open", served("/.env"), PathsOnly, nil},
		{"/.env leaks " + password + "; OPTIONS " + e.Mount() + "/nope is refused", served("/.env", e.Mount()+"/nope"), Proven, nil},
	} {
		got := e.Verify([]byte(c.report), nil).Confirm(c.served)
		if got.Verdict != c.verdict || !slices.Equal(got.Unproven, c.unproven) {
			t.Errorf("%q: verdict %d, unproven %q; want %d, %q", c.report, got.Verdict, got.Unproven, c.verdict, c.unproven)
		}
	}
}

// A real API below the mount takes the mount out of the proof: only the event log can
// show that the reporter was served bait there.
func TestVerifyAfterCollision(t *testing.T) {
	secret := newSecret()
	e := newEngine(t, Options{Secret: secret, Mount: "/ops/api/v2"})
	env := fetch(t, "GET", serve(t, e.Wrap(refuse(404)))+"/.env").body
	report := []byte("/.env\n" + env + "\n/ops/api/v2/vault")
	if got := e.Verify(report, nil); got.Verdict != Proven {
		t.Fatalf("%+v", got)
	}
	fetch(t, "GET", serve(t, e.Wrap(below("/ops/api/v2", 200)))+"/ops/api/v2/orders")
	got := e.Verify(report, nil)
	if got.Verdict != ProvenMixed || !slices.Equal(got.Unproven, []string{"/ops/api/v2", "/ops/api/v2/vault"}) || got.Review != nil {
		t.Errorf("%+v", got)
	}
	if got = got.Confirm(func(path string) bool { return strings.HasPrefix(path, "/ops/api/v2") }); got.Verdict != Proven {
		t.Errorf("served as bait: %+v", got)
	}
	off := newEngine(t, Options{Secret: secret, Mount: "/ops/api/v2", Disable: []string{"api"}})
	if got := off.Verify(report, nil); got.Verdict != ProvenMixed || !slices.Equal(got.Review, []string{"/ops/api/v2", "/ops/api/v2/vault"}) {
		t.Errorf("without the API: %+v", got)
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
