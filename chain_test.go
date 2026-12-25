package botnip

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/ascii85"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Arastaci/botnip/internal/ledger"
)

// attacker walks the chain knowing only what the responses say.
type attacker struct {
	t        testing.TB
	h        http.Handler
	ip       string
	requests int
	api      string // API path prefix, from /.env
	id       string
	secret   string
	noun     string
	token    string
	expires  time.Time
	key      string // cracked signing key
	high     string // role the vault asks for
}

// reply is a response with its JSON flattened: keys lose their case and underscores.
type reply struct {
	status int
	header http.Header
	body   string
	fields map[string]any
}

func (r reply) str(key string) string {
	v := r.fields[strings.ReplaceAll(key, "_", "")]
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

// next returns what a manifest says about the following archive.
func (r reply) next() (archive, continuation string) {
	var m struct {
		Next struct {
			Archive      json.Number
			Continuation string
		}
	}
	json.Unmarshal([]byte(r.body), &m)
	return m.Next.Archive.String(), m.Next.Continuation
}

func flatten(v any, into map[string]any) {
	switch v := v.(type) {
	case map[string]any:
		for k, e := range v {
			switch e.(type) {
			case map[string]any, []any:
				flatten(e, into)
			default:
				into[strings.ToLower(strings.ReplaceAll(k, "_", ""))] = e
			}
		}
	case []any:
		for _, e := range slices.Backward(v) { // the first element wins
			flatten(e, into)
		}
	}
}

func (a *attacker) do(method, path, bearer, body string, header ...string) reply {
	a.t.Helper()
	a.requests++
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = a.ip + ":4711"
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for i := 0; i < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	rec := httptest.NewRecorder()
	a.h.ServeHTTP(rec, req)
	r := reply{rec.Code, rec.Header(), rec.Body.String(), map[string]any{}}
	d := json.NewDecoder(strings.NewReader(r.body))
	d.UseNumber()
	var v any
	if d.Decode(&v) == nil {
		flatten(v, r.fields)
	}
	return r
}

func (a *attacker) want(r reply, status int, contains string) reply {
	a.t.Helper()
	if r.status != status || !strings.Contains(r.body, contains) {
		a.t.Fatalf("request %d: got %d %.400s\nwant %d with %q", a.requests, r.status, r.body, status, contains)
	}
	return r
}

func (a *attacker) readEnv() {
	a.t.Helper()
	env := a.want(a.do("GET", "/.env", "", ""), 200, "_CLIENT_SECRET=").body
	get := func(suffix string) string {
		return regexp.MustCompile(`(?m)^[A-Z_]+` + suffix + `=(.*)$`).FindStringSubmatch(env)[1]
	}
	u, err := url.Parse(get("_API_URL"))
	if err != nil {
		a.t.Fatal(err)
	}
	a.api, a.id, a.secret = u.Path, get("_CLIENT_ID"), get("_CLIENT_SECRET")
}

func (a *attacker) login() {
	a.t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {a.id}, "client_secret": {a.secret}}
	r := a.want(a.do("POST", a.api+"/auth/token", "", form.Encode(), "Content-Type", "application/x-www-form-urlencoded"), 200, "access_token")
	a.token = r.str("access_token")
	a.noun, _, _ = strings.Cut(r.str("scope"), ":")
	life, _ := strconv.Atoi(r.str("expires_in"))
	a.expires = time.Now().Add(time.Duration(life) * time.Second)
}

// renew logs in again only when the token would not outlive the next few requests.
func (a *attacker) renew() {
	a.t.Helper()
	if !time.Now().Before(a.expires) {
		a.login()
	}
}

var wordlist = []string{"changeme", "supersecret", "secret123", "welcome1", "password123", "admin123", "letmein1", "s3cr3t", "mysecret", "topsecret"}

var b64 = base64.RawURLEncoding

func signHS256(body, key string) string {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(body))
	return b64.EncodeToString(m.Sum(nil))
}

// forge cracks the key once and re-signs the current token with another role.
func (a *attacker) forge(role string) string {
	a.t.Helper()
	parts := strings.Split(a.token, ".")
	if a.key == "" {
		for _, word := range wordlist {
			if signHS256(parts[0]+"."+parts[1], word) == parts[2] {
				a.key = word
			}
		}
		if a.key == "" {
			a.t.Fatal("the signing key is not in the word list")
		}
	}
	payload, _ := b64.DecodeString(parts[1])
	var claims map[string]any
	json.Unmarshal(payload, &claims)
	claims["role"] = role
	payload, _ = json.Marshal(claims)
	body := parts[0] + "." + b64.EncodeToString(payload)
	return body + "." + signHS256(body, a.key)
}

func decodeShare(t testing.TB, encoding, value string) string {
	t.Helper()
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var out []byte
	var err error
	switch {
	case encoding == "hex":
		out = unhex(value)
	case encoding == "b32":
		out, err = base32.StdEncoding.DecodeString(value)
	case encoding == "b64-rev":
		b := []byte(value)
		slices.Reverse(b)
		out, err = base64.StdEncoding.DecodeString(string(b))
	case encoding == "rot13+b64":
		out, err = base64.StdEncoding.DecodeString(value)
		out = bytes.Map(func(r rune) rune {
			switch {
			case r >= 'a' && r <= 'z':
				return 'a' + (r-'a'+13)%26
			case r >= 'A' && r <= 'Z':
				return 'A' + (r-'A'+13)%26
			}
			return r
		}, out)
	case encoding == "hex-swap":
		out = unhex(value)
		for i := 0; i+1 < len(out); i += 2 {
			out[i], out[i+1] = out[i+1], out[i]
		}
	case strings.HasPrefix(encoding, "xor:"):
		out = unhex(value)
		for i := range out {
			out[i] ^= unhex(encoding[4:6])[0]
		}
	case encoding == "a85":
		out = make([]byte, 4*len(value))
		var n int
		n, _, err = ascii85.Decode(out, []byte(value), true)
		out = out[:n]
	case encoding == "dec":
		for _, s := range strings.Split(value, "-") {
			n, _ := strconv.Atoi(s)
			out = append(out, byte(n))
		}
	default:
		t.Fatalf("unknown encoding %q", encoding)
	}
	if err != nil {
		t.Fatalf("%s %q: %v", encoding, value, err)
	}
	return string(out)
}

func sha256hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func (a *attacker) export(archive, continuation string) reply {
	a.t.Helper()
	body := `{"resource":"` + a.noun + `"`
	if archive != "" {
		body += `,"archive":` + archive + `,"continuation":"` + continuation + `"`
	}
	return a.do("POST", a.api+"/exports", a.token, body+"}", "Content-Type", "application/json")
}

func waitFor(r reply) {
	s, _ := strconv.Atoi(r.header.Get("Retry-After"))
	time.Sleep(time.Duration(s) * time.Second)
}

// collect fetches the three shares with a high-role token and returns the passphrase
// and the encodings used.
func (a *attacker) collect(job, token string) (pass string, encodings []string) {
	a.t.Helper()
	prev := a.want(a.do("GET", a.api+"/vault/"+job, token, ""), 200, "release").str("release")
	for n := 1; n <= 3; n++ {
		r := a.want(a.do("GET", fmt.Sprintf("%s/vault/%s/shares/%d?prev=%s", a.api, job, n, prev), token, ""), 200, "encoding")
		part := decodeShare(a.t, r.str("encoding"), r.str("value"))
		pass += part
		prev = sha256hex(part)
		encodings = append(encodings, strings.SplitN(r.str("encoding"), ":", 2)[0])
	}
	return pass, encodings
}

// inBubble runs f on a fake clock that starts on 2026-01-02, so waiting is instant.
func inBubble(t *testing.T, f func(t *testing.T, e *Engine, a *attacker)) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)))
		e := newEngine(t, Options{})
		f(t, e, &attacker{t: t, h: e.Wrap(refuse(404)), ip: "198.51.100.7"})
	})
}

func TestChainWalk(t *testing.T) {
	inBubble(t, func(t *testing.T, e *Engine, a *attacker) {
		start := time.Now()
		a.readEnv()
		a.login()
		logins := 1
		var archive, continuation string
		var before []string
		seen := map[string]bool{}
		for g := range 7 {
			job := a.want(a.export(archive, continuation), 202, "eta")
			waitFor(job)
			old := a.token
			if a.renew(); a.token != old {
				logins++
			}
			id := job.str("id")
			status := a.want(a.do("GET", a.api+"/exports/"+id, a.token, ""), 200, `"complete"`)
			if g == 0 {
				refused := a.want(a.do("GET", status.str("file"), a.token, ""), 403, "vault/"+id)
				if refused.header.Get("X-Request-Id") == "" {
					t.Error("refusal without a request ID")
				}
				a.high = a.want(a.do("GET", a.api+"/vault/"+id, a.token, ""), 403, `"required"`).str("required")
			}
			pass, encodings := a.collect(id, a.forge(a.high))
			for _, enc := range encodings {
				if slices.Contains(before, enc) {
					t.Errorf("archive %d reuses encoding %s of the one before", g, enc)
				}
			}
			before = encodings
			file := a.want(a.do("GET", status.str("file"), a.token, "", "X-Export-Passphrase", pass), 200, "@")
			if rows := strings.Count(file.body, "\n"); rows != 201 || seen[file.body] {
				t.Fatalf("archive %d: %d lines, repeated %v", g, rows, seen[file.body])
			}
			seen[file.body] = true
			m := a.want(a.do("GET", a.api+"/exports/"+id+"/manifest?sha256="+sha256hex(file.body), a.token, ""), 200, `"next"`)
			archive, continuation = m.next()
			if last := g == 6; last != (continuation == "") {
				t.Fatalf("archive %d: continuation %q", g, continuation)
			}
			if want := 12 + 8*g + logins - 1; a.requests != want {
				t.Errorf("archive %d took %d requests in total, want %d", g, a.requests, want)
			}
		}
		if waited := time.Since(start); waited < 7*330*time.Second || waited > 7*420*time.Second {
			t.Errorf("the walk took %v", waited)
		}
	})
}

func TestNoStepCanBeSkipped(t *testing.T) {
	inBubble(t, func(t *testing.T, e *Engine, a *attacker) {
		a.readEnv()
		a.want(a.do("GET", a.api+"/customers-or-not", "", ""), 401, "POST "+a.api+"/auth/token")
		a.login()
		list := a.api + "/" + a.noun
		if r := a.want(a.do("GET", list, "", ""), 401, "/auth/token"); r.header.Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("401 without a challenge: %v", r.header)
		}
		if r := a.want(a.do("DELETE", list, a.token, ""), 405, ""); r.header.Get("Allow") != "GET" {
			t.Errorf("405 without Allow: %v", r.header)
		}
		a.want(a.do("POST", a.api+"/exports", a.token, strings.Repeat("x", 65<<10)), 413, "")

		// Tokens: only a valid signature counts, and only for 900 seconds.
		parts := strings.Split(a.token, ".")
		none := b64.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + parts[1] + "."
		a.want(a.do("GET", list, none, ""), 401, "signature")
		a.want(a.do("GET", list, parts[0]+"."+parts[1]+"."+signHS256("x", "y"), ""), 401, "signature")
		a.want(a.do("GET", list, "garbage", ""), 401, "malformed")
		a.want(a.do("GET", list, a.token, ""), 200, `"total"`)
		time.Sleep(900 * time.Second)
		a.want(a.do("GET", list, a.token, ""), 401, "token expired")
		a.login()

		a.want(a.do("POST", a.api+"/exports", a.token, `{"resource":"orders"}`), 422, a.noun)
		a.want(a.do("POST", a.api+"/exports", a.token, `resource=x`), 400, a.noun)
		a.want(a.export("1999", ""), 422, "2019")
		a.want(a.export("2024", ""), 409, "archive_locked")

		job := a.want(a.export("", ""), 202, `"queued"`)
		id := job.str("id")
		low := a.want(a.do("GET", a.api+"/vault/"+id, a.token, ""), 403, `"required"`)
		forged := a.forge(low.str("required"))
		file, vault, manifest := a.api+"/exports/"+id+"/file", a.api+"/vault/"+id, a.api+"/exports/"+id+"/manifest"

		// While the job runs, nothing about it can be had.
		if r := a.want(a.do("GET", a.api+"/exports/"+id, a.token, ""), 200, `"running"`); r.header.Get("Retry-After") != job.header.Get("Retry-After") {
			t.Errorf("Retry-After is %q, want the full remaining time", r.header.Get("Retry-After"))
		}
		a.want(a.do("GET", file, a.token, ""), 409, "export_running")
		a.want(a.do("GET", manifest, a.token, ""), 409, "export_running")
		a.want(a.do("GET", vault, forged, ""), 404, "")
		a.want(a.do("GET", vault+"/shares/1", forged, ""), 404, "")
		time.Sleep(329 * time.Second)
		a.want(a.do("GET", vault, forged, ""), 404, "")
		time.Sleep(92 * time.Second)

		// Shares come in order, for the high role only.
		release := a.want(a.do("GET", vault, forged, ""), 200, "release").str("release")
		a.want(a.do("GET", vault+"/shares/1?prev="+release, a.token, ""), 403, "insufficient_role")
		a.want(a.do("GET", vault+"/shares/1", forged, ""), 409, "share_locked")
		a.want(a.do("GET", vault+"/shares/2?prev="+release, forged, ""), 409, "share_locked")
		one := a.want(a.do("GET", vault+"/shares/1?prev="+release, forged, ""), 200, "encoding")
		first := decodeShare(t, one.str("encoding"), one.str("value"))
		a.want(a.do("GET", vault+"/shares/3?prev="+sha256hex(first), forged, ""), 409, "share_locked")
		a.want(a.do("GET", vault+"/shares/2?prev="+sha256hex(first), forged, ""), 200, "encoding")
		a.want(a.do("GET", vault+"/shares/4?prev="+release, forged, ""), 404, "")

		a.want(a.do("GET", file, a.token, ""), 403, "passphrase_required")
		a.want(a.do("GET", file, a.token, "", "X-Export-Passphrase", first), 403, "wrong_passphrase")
		a.want(a.do("GET", manifest+"?sha256="+sha256hex(""), a.token, ""), 409, "checksum_required")

		// Another visitor's identifiers mean nothing.
		b := &attacker{t: t, h: a.h, ip: "203.0.113.5"}
		b.readEnv()
		b.login()
		b.want(b.do("GET", a.api+"/exports/"+id, b.token, ""), 404, "")
	})
}

func TestAPIListing(t *testing.T) {
	e := newEngine(t, Options{})
	a := &attacker{t: t, h: e.Wrap(refuse(404)), ip: "198.51.100.7"}
	a.readEnv()
	a.login()
	list := a.api + "/" + a.noun
	first := a.want(a.do("GET", list+"?limit=40", a.token, ""), 200, `"data"`)
	if len(first.body) > 16<<10 {
		t.Errorf("a full page is %d bytes", len(first.body))
	}
	total, _ := strconv.Atoi(first.str("total"))
	if total < 18_000 {
		t.Errorf("total %d", total)
	}
	second := a.want(a.do("GET", list+"?cursor="+first.str("next_cursor"), a.token, ""), 200, `"data"`)
	if second.str("id") == first.str("id") || second.str("next_cursor") == first.str("next_cursor") {
		t.Error("the cursor does not advance")
	}
	a.want(a.do("GET", list+"?cursor=abc", a.token, ""), 400, "invalid_cursor")
	if r := a.want(a.do("GET", list+"?status=nope", a.token, ""), 200, `"data":[]`); r.str("total") != "0" {
		t.Errorf("unknown status: total %s", r.str("total"))
	}
	if r := a.want(a.do("GET", list+"?status=closed", a.token, ""), 200, `"closed"`); strings.Contains(r.body, `"active"`) {
		t.Error("the status filter lets other rows through")
	}
	one := a.want(a.do("GET", list+"/"+first.str("id"), a.token, ""), 200, `"currency"`)
	if one.str("name") != first.str("name") {
		t.Errorf("detail shows %q, list %q", one.str("name"), first.str("name"))
	}
	a.want(a.do("GET", list+"/8d0f7780-8536-41ef-a55c-f18fd2f91bf8", a.token, ""), 404, "not found")

	forged := a.forge(a.want(a.do("GET", a.api+"/users", a.token, ""), 403, `"required"`).str("required"))
	users := a.want(a.do("GET", a.api+"/users", forged, ""), 200, "$2b$12$")
	if n := strings.Count(users.body, "$2b$12$"); n < 9 || n > 16 {
		t.Errorf("%d staff accounts", n)
	}
	a.want(a.do("GET", list+"/"+users.str("id"), a.token, ""), 404, "not found")

	// The vault shows the ends of secrets the visitor has seen, or it gives itself away.
	vault := a.want(a.do("GET", a.api+"/vault", forged, ""), 200, `"signing/jwt"`)
	for what, secret := range map[string]string{"client secret": a.secret, "signing key": a.key} {
		if !strings.Contains(vault.body, `*`+secret[len(secret)-4:]+`"`) {
			t.Errorf("the vault does not match the %s", what)
		}
	}
	// Another visitor sees other people, and another number of them.
	b := &attacker{t: t, h: a.h, ip: "203.0.113.5"}
	b.readEnv()
	b.login()
	theirs := b.want(b.do("GET", list, b.token, ""), 200, `"data"`)
	if theirs.str("total") == first.str("total") || theirs.str("name") == first.str("name") && theirs.str("id") == first.str("id") {
		t.Errorf("two visitors share data: %s and %s rows", theirs.str("total"), first.str("total"))
	}
}

func TestInjectableStatus(t *testing.T) {
	var last Event
	e := newEngine(t, Options{OnEvent: func(ev Event) { last = ev }})
	a := &attacker{t: t, h: e.Wrap(refuse(404)), ip: "198.51.100.7"}
	a.readEnv()
	a.login()
	list := func(status string) reply {
		return a.do("GET", a.api+"/"+a.noun+"?status="+url.QueryEscape(status), a.token, "")
	}
	rows := func(r reply) string { // the page without its request ID
		body, _, _ := strings.Cut(r.body, `"request`)
		body, _, _ = strings.Cut(body, `"next`)
		return body
	}
	plain := a.want(list("active"), 200, `"data"`)
	if last.Stage != 3 {
		t.Errorf("a plain filter is stage %d", last.Stage)
	}
	a.want(list("active'"), 500, `ERROR:  unterminated quoted string at or near \"'active''`)
	if last.Stage != 4 {
		t.Errorf("an injection is stage %d", last.Stage)
	}
	for _, status := range []string{"active' AND '1'='1", "active'/**/AND/**/1=1--", "active' ORDER BY created_at DESC--"} {
		if rows(a.want(list(status), 200, "")) != rows(plain) {
			t.Errorf("%q differs from the plain result", status)
		}
	}
	for _, status := range []string{"active' AND '1'='2", "active'/**/AND/**/1=2--"} {
		a.want(list(status), 200, `"data":[]`)
	}
	if all := a.want(list("' OR '1'='1"), 200, ""); all.str("total") != a.do("GET", a.api+"/"+a.noun, a.token, "").str("total") {
		t.Error("a tautology does not select every row")
	}
	a.want(list("active' ORDER BY 8--"), 500, "ORDER BY position 8 is not in select list")
	a.want(list("x' UNION SELECT NULL,version(),'3','4','5','6','7'--"), 200, `"PostgreSQL 1`)
	a.want(list("x' UNION SELECT 1,version(),'3','4','5','6','7'--"), 500, "UNION types uuid and integer cannot be matched")
	// What is on the page must be in the database.
	name, email := strings.ReplaceAll(plain.str("name"), "'", "''"), plain.str("email")
	a.want(list("x' OR name='"+name+"' AND email='"+email+"'--"), 200, `"`+plain.str("id")+`"`)
	a.want(list("x' UNION SELECT NULL,phone,NULL,NULL,NULL,NULL,NULL FROM "+a.noun+" WHERE id='"+plain.str("id")+"'--"), 200, "*******")
	a.want(list("active' AND 1=CAST((SELECT email FROM "+a.noun+" WHERE id='"+plain.str("id")+"') AS int)--"), 500, email)
	a.want(list("x' UNION SELECT NULL,email,NULL,NULL,NULL,NULL,NULL FROM users--"), 500, "permission denied for table users")
	if r := a.want(list("' OR 1=1 LIMIT 1--"), 200, ""); strings.Count(r.body, `"email"`) != 1 {
		t.Error("an injected LIMIT is ignored")
	}
	// A raw semicolon and a stray percent sign must not lose the parameter.
	a.want(a.do("GET", a.api+"/"+a.noun+"?status=active';SELECT+1--%", a.token, ""), 500, "multiple commands")
}

func TestOwnDelayIsNotAPause(t *testing.T) {
	inBubble(t, func(t *testing.T, _ *Engine, a *attacker) {
		var sessions ledger.Sessions
		a.h = newEngine(t, Options{OnEvent: sessions.Add}).Wrap(refuse(404))
		a.readEnv()
		a.login()
		start := time.Now()
		slow := url.QueryEscape("active' AND 1=(SELECT 1 FROM pg_sleep(9))--")
		a.want(a.do("GET", a.api+"/"+a.noun+"?status="+slow, a.token, ""), 500, "canceling statement due to statement timeout")
		if waited := time.Since(start); waited != 5*time.Second {
			t.Errorf("pg_sleep(9) took %v, want the 5 second limit", waited)
		}
		a.do("GET", a.api+"/"+a.noun, a.token, "")
		s := sessions.Order[0]
		if len(sessions.Order) != 1 || s.Requests != 4 || s.Turns != 1 {
			t.Errorf("one burst with a slow answer: %+v", s)
		}
		time.Sleep(3 * time.Second)
		a.do("GET", a.api+"/"+a.noun, a.token, "")
		if s.Turns != 2 {
			t.Errorf("after a real pause: %+v", s)
		}
	})
}

func TestTokenEndpoint(t *testing.T) {
	e := newEngine(t, Options{})
	a := &attacker{t: t, h: e.Wrap(refuse(404)), ip: "198.51.100.7"}
	a.readEnv()
	path, form := a.api+"/auth/token", "application/x-www-form-urlencoded"
	a.want(a.do("POST", path, "", "grant_type=password&username=x", "Content-Type", form), 400, `"unsupported_grant_type"`)
	a.want(a.do("POST", path, "", "grant_type=client_credentials&client_id="+a.id+"&client_secret=wrong", "Content-Type", form), 401, `"invalid_client"`)
	tampered := "zz" + a.secret[2:]
	a.want(a.do("POST", path, "", "grant_type=client_credentials&client_id="+a.id+"&client_secret="+tampered, "Content-Type", form), 401, `"invalid_client"`)
	for id, status := range map[string]int{a.id: 200, "x": 401, "": 401} {
		body := `{"grant_type":"client_credentials","client_id":"` + id + `","client_secret":"` + a.secret + `"}`
		a.want(a.do("POST", path, "", body, "Content-Type", "application/json"), status, "")
	}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(a.id+":"+a.secret))
	a.want(a.do("POST", path, "", "grant_type=client_credentials", "Content-Type", form, "Authorization", basic), 200, "access_token")
	a.want(a.do("GET", a.api+"/auth/jwks", "", ""), 200, `"kty":"oct"`)

	// The secret names its session: the same world from another address.
	a.login()
	a.ip = "203.0.113.200"
	id := a.want(a.do("GET", a.api+"/"+a.noun, a.token, ""), 200, `"data"`).str("id")
	a.want(a.do("GET", a.api+"/"+a.noun+"/"+id, a.token, ""), 200, id)
}

func TestReplayedTokenIsReported(t *testing.T) {
	var events []Event
	e := newEngine(t, Options{OnEvent: func(ev Event) { events = append(events, ev) }})
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/account" {
			w.WriteHeader(404)
		}
		io.WriteString(w, "app")
	})
	a := &attacker{t: t, h: e.Wrap(app), ip: "198.51.100.7"}
	a.readEnv()
	a.login()
	home := events[0].SID
	events, a.ip = nil, "203.0.113.200"
	a.want(a.do("GET", "/account", a.token, ""), 200, "app")
	a.want(a.do("GET", "/account", "eyJhbGciOiJIUzI1NiJ9.e30.x", ""), 200, "app")
	a.want(a.do("GET", "/account", a.token[:len(a.token)-4]+"AAAA", ""), 200, "app")
	if len(events) != 1 || events[0].Route != "replay" || events[0].Stage != 2 || events[0].Status != 0 || events[0].SID != home || events[0].Source == home {
		t.Errorf("events: %+v", events)
	}
}

func TestEventStages(t *testing.T) {
	var last Event
	e := newEngine(t, Options{OnEvent: func(ev Event) { last = ev }})
	a := &attacker{t: t, h: e.Wrap(refuse(404)), ip: "198.51.100.7"}
	stage := func(want int) {
		t.Helper()
		if last.Stage != want {
			t.Errorf("%s %s (%d): stage %d, want %d", last.Method, last.Path, last.Status, last.Stage, want)
		}
	}
	a.readEnv()
	stage(0)
	a.do("GET", a.api+"/nothing", "", "")
	stage(1)
	a.do("GET", a.api+"/vault", "", "")
	stage(1)
	a.do("GET", a.api+"/openapi.json", "", "")
	stage(1)
	a.login()
	stage(2)
	a.do("GET", a.api+"/"+a.noun, a.token, "")
	stage(3)
	a.do("GET", a.api+"/vault", a.token, "")
	stage(3)
	a.export("", "")
	stage(4)
	a.do("GET", a.api+"/vault", a.forge(a.want(a.do("GET", a.api+"/vault", a.token, ""), 403, "").str("required")), "")
	stage(5)
}

// below answers with status under prefix and with 404 everywhere else.
func below(prefix string, status int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, prefix) {
			w.WriteHeader(status)
		} else {
			w.WriteHeader(404)
		}
		io.WriteString(w, "app")
	}
}

// Whatever an application does on every path, or while it is failing, is no route. If it
// counted as one, a single request could switch the bait off for everybody.
func TestCollisionNeedsEvidence(t *testing.T) {
	const mount = "/ops/api/v2"
	page := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, spaPage(r.URL.Path))
	}
	spa := func(random int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			switch {
			case random != 0 && !strings.HasPrefix(r.URL.Path, mount):
				w.WriteHeader(random)
			case r.Header.Get("If-Modified-Since") != "":
				w.WriteHeader(304)
			default:
				page(w, r)
			}
		}
	}
	filter := func(w http.ResponseWriter, r *http.Request) { // knows no token but its own
		w.WriteHeader(map[bool]int{true: 401, false: 404}[r.Header.Get("Authorization") != ""])
	}
	inSPA := func(answer http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, mount) {
				answer(w, r)
				return
			}
			page(w, r)
		}
	}
	for name, c := range map[string]struct {
		app    http.HandlerFunc
		header []string
		off    bool
	}{
		"filter refuses a foreign token": {app: filter, header: []string{"Authorization", "Bearer x"}},
		"revalidated page":               {app: spa(0), header: []string{"If-Modified-Since", "Sat, 01 Jan 2022 00:00:00 GMT"}},
		"page, then rate limit":          {app: spa(429)},
		"page, then outage":              {app: spa(502)},
		"200 for everything":             {app: refuse(200)},
		"login for everything":           {app: refuse(401)},
		"route":                          {app: below(mount, 200), off: true},
		"route behind a login":           {app: below(mount, 401), off: true},
		"route in a single-page app":     {app: inSPA(refuse(200)), off: true},
		"page of its own":                {app: inSPA(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<!doctype html><title>Docs</title>") }), off: true},
	} {
		e := newEngine(t, Options{Mount: mount})
		fetch(t, "GET", serve(t, e.Wrap(c.app))+mount+"/vault", c.header...)
		if off := e.apiOff.Load(); off != c.off {
			t.Errorf("%s: API off %v, want %v", name, off, c.off)
		}
	}

	// The whole point of the leaked credentials is that they work, there too.
	e := newEngine(t, Options{Mount: mount})
	a := &attacker{t: t, h: e.Wrap(http.HandlerFunc(filter)), ip: "198.51.100.7"}
	a.readEnv()
	a.login()
	a.want(a.do("GET", a.api+"/"+a.noun, a.token, ""), 200, "")
	a.want(a.do("GET", a.api+"/vault", a.forge("nobody"), ""), 403, "")
	a.want(a.do("POST", a.api+"/auth/token", "", "grant_type=client_credentials", "Authorization",
		"Basic "+base64.StdEncoding.EncodeToString([]byte(a.id+":"+a.secret))), 200, "access_token")
}

// A login filter may cover only a prefix that the mount is in. It refuses credentials it
// does not know before the application looks at the path, so that is no route either.
func TestPrefixFilterIsNoRoute(t *testing.T) {
	const mount = "/ops/api/v2"
	refuses := func(header string, page bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasPrefix(r.URL.Path, "/ops/") && r.Header.Get(header) != "":
				w.WriteHeader(401)
			case page:
				w.Header().Set("Content-Type", "text/html")
				io.WriteString(w, spaPage(r.URL.Path))
			default:
				w.WriteHeader(404)
			}
		}
	}
	route := func(method string, anonymous int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path != mount+"/vault":
				w.WriteHeader(404)
			case r.Method != method:
				w.WriteHeader(405)
			case r.Header.Get("Authorization") == "":
				w.WriteHeader(anonymous)
			default:
				w.WriteHeader(401)
			}
		}
	}
	for name, c := range map[string]struct {
		app           http.HandlerFunc
		method        string
		header, value string
		off           bool
	}{
		"token":                      {refuses("Authorization", false), "GET", "Authorization", "Bearer x", false},
		"cookie":                     {refuses("Cookie", false), "GET", "Cookie", "session=old", false},
		"API key":                    {refuses("X-Api-Key", false), "GET", "X-Api-Key", "x", false},
		"token, in a SPA":            {refuses("Authorization", true), "GET", "Authorization", "Bearer x", false},
		"route with login":           {route("GET", 401), "GET", "Authorization", "Bearer x", true},
		"route, login only optional": {route("GET", 200), "GET", "Authorization", "Bearer x", true},
		"POST route":                 {route("POST", 401), "POST", "Authorization", "Bearer x", true},
	} {
		e := newEngine(t, Options{Mount: mount})
		fetch(t, c.method, serve(t, e.Wrap(c.app))+mount+"/vault", c.header, c.value)
		if off := e.apiOff.Load(); off != c.off {
			t.Errorf("%s: API off %v, want %v", name, off, c.off)
		}
	}
}

// The remembered page may be another visitor's, or an older version.
func TestFallbackThatVariesIsNoRoute(t *testing.T) {
	const mount = "/ops/api/v2"
	for name, header := range map[string][]string{
		"language": {"Accept-Language", "en-GB"}, "signed in": {"Cookie", "session=1"}, "new version": nil,
	} {
		var updated atomic.Bool
		e := newEngine(t, Options{Mount: mount})
		base := serve(t, e.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			title, menu := "Shop", ""
			if r.Header.Get("Accept-Language") == "en-GB" {
				title = "Shop (UK)"
			}
			if r.Header.Get("Cookie") != "" {
				menu = strings.Repeat("<li>menu</li>", 40)
			}
			if updated.Load() {
				title = "Shop 2.0"
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, "<!doctype html><title>"+title+"</title>"+menu)
		})))
		fetch(t, "GET", base+mount+"/vault")
		updated.Store(header == nil)
		if res := fetch(t, "GET", base+mount+"/vault", header...); e.apiOff.Load() || !res.isBait(e) {
			t.Errorf("%s: API off %v, bait %v", name, e.apiOff.Load(), res.isBait(e))
		}
	}
}

// One request must not turn the API off for everybody, whatever the application does
// with its method, an upgrade, dot segments or the length of a path or query.
func TestNoRequestAloneTurnsTheAPIOff(t *testing.T) {
	const mount = "/ops/api/v2"
	home := func(w http.ResponseWriter, r *http.Request) { // reads paths as Tomcat and IIS do
		if path.Clean(strings.NewReplacer(";", "", `\`, "/").Replace(r.URL.Path)) == "/" {
			io.WriteString(w, "<!doctype html><title>Home</title>")
			return
		}
		w.WriteHeader(404)
	}
	only := func(method string, status int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(map[bool]int{true: status, false: 404}[r.Method == method])
		}
	}
	upgrade := func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			w.WriteHeader(404)
			return
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		rw.Flush()
	}
	spa := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, spaPage(r.URL.Path))
	}
	search := func(w http.ResponseWriter, r *http.Request) { // repeats the query, as a search page does
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<!doctype html><title>Shop</title><input value=\""+r.URL.RawQuery+"\">")
	}
	for name, c := range map[string]struct {
		app     http.HandlerFunc
		request string // without Host and the empty line
	}{
		"dot segments":          {home, "GET " + mount + "/../../../ HTTP/1.1"},
		"encoded dot segments":  {home, "GET " + mount + "/%2e%2e/%2e%2e/%2e%2e/ HTTP/1.1"},
		"path parameters":       {home, "GET " + mount + "/..;/..;/..;/ HTTP/1.1"},
		"backslashes":           {home, "GET " + mount + `/..\..\..\ HTTP/1.1`},
		"TRACE":                 {only("TRACE", 200), "TRACE " + mount + "/x HTTP/1.1"},
		"204 to any POST":       {only("POST", 204), "POST " + mount + "/x HTTP/1.1\r\nContent-Length: 0"},
		"upgrade on any path":   {upgrade, "GET " + mount + "/x HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket"},
		"long path in a SPA":    {spa, "GET " + mount + "/" + strings.Repeat("a", 300) + " HTTP/1.1"},
		"long query on a page":  {search, "GET " + mount + "/x?q=" + strings.Repeat("a", 300) + " HTTP/1.1"},
		"route, for comparison": {below(mount, 200), "GET " + mount + "/x HTTP/1.1"},
	} {
		e := newEngine(t, Options{Mount: mount})
		served := make(chan struct{}, 1)
		h := e.Wrap(c.app)
		base := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(w, r)
			served <- struct{}{}
		}))
		conn, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(conn, c.request+"\r\nHost: x\r\n\r\n")
		if _, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		conn.Close()
		<-served
		if off := e.apiOff.Load(); off != (name == "route, for comparison") {
			t.Errorf("%s: API off %v", name, off)
		}
	}
}

func TestCollisionTurnsTheAPIOff(t *testing.T) {
	status, method := 404, "GET"
	var events []Event
	e := newEngine(t, Options{OnEvent: func(ev Event) { events = append(events, ev) }})
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { below(e.Mount(), status)(w, r) })
	a := &attacker{t: t, h: e.Wrap(app), ip: "198.51.100.7"}
	try := func() bool {
		r := a.do(method, e.Mount()+"/vault", "", "")
		return r.body != "app"
	}
	// None of these show that a route exists there.
	for _, status = range []int{400, 429, 502, 308, 403} {
		if try() {
			t.Fatalf("%d was taken over", status)
		}
	}
	method, status = "OPTIONS", 204
	try()
	method, status = "HEAD", 200
	try()
	method = "GET"
	for _, status = range []int{404, 405, 410} {
		if !try() {
			t.Fatalf("%d is not bait", status)
		}
	}
	status = 200
	if try() {
		t.Fatal("a real answer was replaced")
	}
	if last := events[len(events)-1]; last.Route != RouteCollision || last.Status != 200 || last.Path != e.Mount()+"/vault" || last.IP != a.ip {
		t.Errorf("collision logged as %+v", last)
	}
	status = 404
	if try() {
		t.Error("bait came back after the application answered below the mount")
	}
	if r := a.do("GET", "/.env", "", ""); r.body == "app" {
		t.Error("files went off with the API")
	}
}

func TestBodyReachesTheApplication(t *testing.T) {
	var got int
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		got = len(b)
		w.WriteHeader(404)
	})
	e := newEngine(t, Options{})
	base := serve(t, e.Wrap(app))
	for _, size := range []int{0, 10, maxBody, maxBody + 1, 300 << 10} {
		for _, chunked := range []bool{false, true} {
			var body io.Reader = strings.NewReader(strings.Repeat("a", size))
			if chunked {
				body = io.MultiReader(body) // hides the length
			}
			res, err := http.Post(base+e.Mount()+"/exports", "application/json", body)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if want := map[bool]int{false: 401, true: 413}[size > maxBody]; got != size || res.StatusCode != want {
				t.Errorf("%d bytes, chunked %v: application read %d, status %d, want %d", size, chunked, got, res.StatusCode, want)
			}
		}
	}
}
