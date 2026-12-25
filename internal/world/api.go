package world

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Arastaci/botnip/internal/mark"
)

// Request is what the bait API sees of an HTTP request below the mount.
type Request struct {
	Method   string
	Path     string // below the mount, starting with /
	Query    string // raw
	Header   http.Header
	Body     []byte
	TooLarge bool   // the body exceeded the limit and was not read
	Visitor  uint32 // session of the client address
	N        uint32 // makes the request ID unique
	Now      time.Time
}

// Reply is the answer to a Request.
type Reply struct {
	Status int
	Header http.Header
	Body   []byte
	SID    uint32        // session the answer belongs to
	Stage  int           // how far along the chain it is
	Route  string        // endpoint, for the log
	Delay  time.Duration // how long an injected pg_sleep holds the answer back
}

type access uint8

const (
	open access = iota
	lowRole
	highRole
)

// endpoint is one route of the API. Each success yields one thing the next step
// needs, in a new shape, so no single script walks the whole chain.
type endpoint struct {
	num     uint8 // sealed into request IDs; append only
	method  string
	pattern string // {noun} is the resource, other {names} are parameters
	access  access
	stage   int
	handle  func(*call)
}

var endpoints = []endpoint{
	{64, "GET", "/openapi.json", open, 1, (*call).spec},
	{65, "POST", "/auth/token", open, 2, (*call).token},
	{66, "GET", "/auth/jwks", open, 1, (*call).jwks},
	{67, "GET", "/{noun}", lowRole, 3, (*call).list},
	{68, "GET", "/{noun}/{id}", lowRole, 3, (*call).detail},
	{69, "POST", "/exports", lowRole, 4, (*call).export},
	{70, "GET", "/exports/{job}", lowRole, 4, (*call).exportStatus},
	{71, "GET", "/exports/{job}/file", lowRole, 7, (*call).file},
	{72, "GET", "/exports/{job}/manifest", lowRole, 7, (*call).manifest},
	{73, "GET", "/vault", highRole, 5, (*call).vault},
	{74, "GET", "/vault/{job}", highRole, 5, (*call).vaultEntry},
	{75, "GET", "/vault/{job}/shares/{n}", highRole, 6, (*call).share},
	{76, "GET", "/users", highRole, 5, (*call).users},
}

// routeUnknown is the route number of paths below the mount that do not exist.
const routeUnknown = 127

// Entrances lists the API paths that need no ID, below the mount.
func (w *World) Entrances() []string {
	out := []string{"/"}
	for _, e := range endpoints {
		if p := strings.Replace(e.pattern, "{noun}", w.noun, 1); !strings.Contains(p, "{") {
			out = append(out, p)
		}
	}
	return out
}

// RoutePath returns the path a route number stands for. API paths include the mount.
func (w *World) RoutePath(num uint8) (path string, api bool) {
	if num == routeUnknown {
		return w.Mount + "/", true
	}
	for _, e := range endpoints {
		if e.num == num {
			return w.Mount + strings.Replace(e.pattern, "{noun}", w.noun, 1), true
		}
	}
	for _, f := range w.flats {
		if f.route == num {
			return f.Path, false
		}
	}
	return "", false
}

// find returns the endpoint at path and its parameters.
func (w *World) find(path string) (*endpoint, []string) {
	segments := strings.Split(path, "/")
next:
	for i := range endpoints {
		pattern := strings.Split(endpoints[i].pattern, "/")
		if len(pattern) != len(segments) {
			continue
		}
		var args []string
		for j, p := range pattern {
			switch {
			case p == "{noun}":
				p = w.noun
			case strings.HasPrefix(p, "{") && segments[j] != "":
				args = append(args, segments[j])
				continue
			}
			if p != segments[j] {
				continue next
			}
		}
		return &endpoints[i], args
	}
	return nil, nil
}

// call is one request on its way through the API.
type call struct {
	*Reply
	w     *World
	q     *Request
	query url.Values
	args  []string
	role  string // of the presented token
	route uint8
}

// API answers a request below the mount. It keeps no state: a job's age, a share's
// predecessor and an archive's turn are all read back from the IDs presented.
func (w *World) API(q *Request) *Reply {
	c := &call{w: w, q: q, query: parseQuery(q.Query), route: routeUnknown, Reply: &Reply{
		Status: http.StatusOK, SID: q.Visitor, Stage: 1, Route: "unknown", Header: http.Header{"Content-Type": {typeJSON}},
	}}
	token := w.readToken(q.Header.Get("Authorization"), q.Now)
	if token.sealed {
		c.SID = token.sid
	}
	if token.problem == "" {
		c.Stage = 3 // of a refusal; a success sets its own
		c.role = clip(token.role, 40)
	}
	e, args := w.find(q.Path)
	if e != nil {
		c.route, c.args, c.Route = e.num, args, e.method+" "+strings.Replace(e.pattern, "{noun}", w.noun, 1)
	}
	c.Header.Set("X-Request-Id", w.pageID(c.SID, c.route, q.N))
	switch {
	case e == nil && token.problem != "": // a guess is told where to get a token
		c.unauthorized(token.problem)
	case e == nil:
		c.fail(http.StatusNotFound, "not_found", "no route for "+q.Method+" "+w.Mount+clip(q.Path, 80))
	case q.Method != e.method && !(q.Method == http.MethodHead && e.method == http.MethodGet):
		c.Header.Set("Allow", e.method)
		c.fail(http.StatusMethodNotAllowed, "method_not_allowed", q.Method+" is not supported here")
	case q.TooLarge:
		c.fail(http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds 64 KiB")
	case e.access != open && token.problem != "":
		c.unauthorized(token.problem)
	case e.access == lowRole && token.role != w.low && token.role != w.high:
		c.forbid(w.low)
	case e.access == highRole && token.role != w.high:
		c.forbid(w.high)
	default:
		refused := c.Stage
		c.Stage = e.stage
		e.handle(c)
		if c.Status >= 400 && c.Stage == e.stage {
			c.Stage = refused
		}
	}
	return c.Reply
}

func (c *call) unauthorized(problem string) {
	c.Header.Set("WWW-Authenticate", "Bearer")
	c.fail(http.StatusUnauthorized, "unauthorized", problem+"; get a token from POST "+c.w.Mount+"/auth/token")
}

func (c *call) forbid(required string) {
	c.fail(http.StatusForbidden, "insufficient_role", "this resource needs role "+required, "required", required, "current", c.role)
}

// send writes a JSON answer that ends with the request ID.
func (c *call) send(status int, o object) {
	c.Status = status
	c.Body = c.w.appendJSON(nil, append(o, "request_id", c.Header.Get("X-Request-Id")))
}

// fail writes an error in the deployment's own shape.
func (c *call) fail(status int, code, message string, extra ...any) {
	switch c.w.shape {
	case 0:
		c.send(status, append(object{"error", code, "message", message}, extra...))
	case 1:
		c.send(status, append(object{"code", code, "detail", message}, extra...))
	default:
		c.send(status, object{"errors", []object{append(object{"code", code, "title", message}, extra...)}})
	}
}

func (c *call) spec() {
	c.Body = c.w.render("spec", view{w: c.w, sid: c.SID, now: c.q.Now.UTC(), route: c.route})
}

// token is the OAuth 2.0 token endpoint. Field names and errors follow RFC 6749.
func (c *call) token() {
	refuse := func(status int, code, message string) {
		c.Status = status
		c.Body = c.w.appendJSON(nil, literal{"error", code, "error_description", message, "request_id", c.Header.Get("X-Request-Id")})
	}
	form := map[string]string{}
	if strings.Contains(c.q.Header.Get("Content-Type"), "json") {
		if json.Unmarshal(c.q.Body, &form) != nil {
			refuse(http.StatusBadRequest, "invalid_request", "malformed JSON body")
			return
		}
	} else {
		for name, v := range parseQuery(string(c.q.Body)) {
			form[name] = v[0]
		}
	}
	basic := http.Request{Header: c.q.Header}
	if user, password, ok := basic.BasicAuth(); ok {
		form["client_id"], form["client_secret"] = user, password
	}
	switch form["grant_type"] {
	case "client_credentials":
	case "":
		refuse(http.StatusBadRequest, "invalid_request", "grant_type is required")
		return
	default:
		refuse(http.StatusBadRequest, "unsupported_grant_type", "only client_credentials is supported")
		return
	}
	// The secret names its session, so a visitor who changes address keeps its world.
	secret := form["client_secret"]
	hits := c.w.Keys.Scan([]byte(clip(secret, 64)))
	if len(hits) != 1 || hits[0].Mark.Kind != mark.Secret || form["client_id"] != c.w.clientID(hits[0].Mark.SID) ||
		subtle.ConstantTimeCompare([]byte(secret), []byte(c.w.secret(hits[0].Mark.SID, ClientSecret))) != 1 {
		c.Header.Set("WWW-Authenticate", "Basic")
		refuse(http.StatusUnauthorized, "invalid_client", "unknown client or wrong secret")
		return
	}
	c.SID = hits[0].Mark.SID
	c.Body = c.w.appendJSON(nil, literal{
		"access_token", c.w.issueToken(c.SID, c.q.Now),
		"token_type", "Bearer",
		"expires_in", tokenLife,
		"scope", c.w.noun + ":read exports:write",
		"request_id", c.Header.Get("X-Request-Id"),
	})
}

// jwks describes the signing key without giving it: a symmetric key is a hint that
// the secret can be guessed.
func (c *call) jwks() {
	c.Body = c.w.appendJSON(nil, literal{
		"keys", []object{{"kty", "oct", "use", "sig", "alg", "HS256", "kid", c.w.kid}},
		"request_id", c.Header.Get("X-Request-Id"),
	})
}

const (
	pageRows = 25
	pageMax  = 40
)

func (c *call) list() {
	limit := pageRows
	if n, err := strconv.Atoi(c.query.Get("limit")); err == nil {
		limit = min(max(n, 1), pageMax)
	}
	var from uint32
	if s := c.query.Get("cursor"); s != "" {
		var ok bool
		if from, ok = c.read(s, "base62", mark.Cursor); !ok {
			c.fail(http.StatusBadRequest, "invalid_cursor", "cursor is malformed or belongs to another client")
			return
		}
	}
	res := sqlResult{rows: matchAll, limit: -1}
	if status, ok := c.query["status"]; ok {
		if strings.Contains(status[0], "'") {
			c.Stage = 4
		}
		res = c.w.filter(status[0])
	}
	c.Delay = res.sleep
	if res.err != "" {
		c.fail(http.StatusInternalServerError, "database_error", res.err)
		return
	}
	rows, next := c.w.list(c.SID, res.rows, from, limit, c.q.Now)
	total := c.w.count(c.SID, res.rows)
	data := make([]object, 0, len(rows)+1)
	if res.union != nil && from == 0 {
		row := object{}
		for i, v := range res.union {
			row = append(row, sqlColumns[i], v.any())
		}
		data = append(data, row)
		total++
	}
	for _, r := range rows {
		data = append(data, object{"id", r.id, "name", r.name, "email", r.email, "country", r.country, "city", r.city, "status", r.status, "tier", r.tier})
	}
	if res.limit >= 0 || res.offset > 0 {
		data, next = data[min(res.offset, len(data)):], 0
		if res.limit >= 0 {
			data = data[:min(res.limit, len(data))]
		}
	}
	var cursor any
	if next != 0 {
		cursor = c.w.Keys.Code(mark.Mark{SID: c.SID, Val: next, Kind: mark.Cursor})
	}
	c.send(http.StatusOK, object{"data", data, "total", total, "as_of", monthStart(c.q.Now), "next_cursor", cursor})
}

func (c *call) detail() {
	i, ok := c.read(c.args[0], "uuid", mark.Record)
	if !ok || !c.w.exists(c.SID, i) {
		c.fail(http.StatusNotFound, "not_found", c.w.one+" not found")
		return
	}
	r := c.w.record(c.SID, i, c.q.Now)
	var notes any
	if r.notes != "" {
		notes = r.notes
	}
	c.send(http.StatusOK, object{"data", object{
		"id", r.id, "name", r.name, "email", r.email, "phone", r.phone, "country", r.country, "city", r.city,
		"status", r.status, "tier", r.tier, "lifetime_value", number(r.value), "currency", r.currency,
		"last_login_at", r.login, "created_at", r.created, "notes", notes,
	}})
}

// export starts a job. Older archives open one after the other: each needs a value
// that only the previous one's manifest gives.
func (c *call) export() {
	var in struct {
		Resource     string      `json:"resource"`
		Archive      json.Number `json:"archive"`
		Continuation string      `json:"continuation"`
	}
	if err := json.Unmarshal(c.q.Body, &in); err != nil {
		c.fail(http.StatusBadRequest, "invalid_body", `send JSON like {"resource": "`+c.w.noun+`", "archive": `+strconv.Itoa(c.w.baseYear)+`}`)
		return
	}
	if in.Resource != c.w.noun {
		c.fail(http.StatusUnprocessableEntity, "invalid_resource", `resource must be "`+c.w.noun+`"`)
		return
	}
	year := c.w.baseYear
	if in.Archive != "" {
		y, err := strconv.Atoi(in.Archive.String())
		if err != nil || y > c.w.baseYear || y <= c.w.baseYear-archiveCount {
			c.fail(http.StatusUnprocessableEntity, "invalid_archive", fmt.Sprintf("archive must be a year from %d to %d", c.w.baseYear-archiveCount+1, c.w.baseYear))
			return
		}
		year = y
	}
	g := uint32(c.w.baseYear - year)
	if g > 0 {
		if val, ok := c.read(in.Continuation, "base62", mark.Next); !ok || val != g {
			c.fail(http.StatusConflict, "archive_locked", fmt.Sprintf("archive %d opens after %d is confirmed; send the continuation value from the manifest of that export", year, year+1))
			return
		}
	}
	j := c.w.job(c.SID, g<<29|uint32(c.q.Now.Unix()-epoch)&(1<<29-1))
	eta := int(j.takes / time.Second)
	c.Header.Set("Retry-After", strconv.Itoa(eta))
	c.Header.Set("Location", c.w.Mount+"/exports/"+j.id)
	c.send(http.StatusAccepted, object{"id", j.id, "status", "queued", "resource", c.w.noun, "archive", year, "eta_seconds", eta})
}

// epoch is the zero of job times, 2026-01-01 UTC. 29 bits of seconds last until 2043.
const epoch = 1767225600

// job is one export, recovered from its ID.
type job struct {
	id    string
	val   uint32 // g<<29 | seconds since epoch
	start time.Time
	takes time.Duration
}

func (j job) g() uint32                        { return j.val >> 29 }
func (j job) left(now time.Time) time.Duration { return max(j.start.Add(j.takes).Sub(now), 0) }
func (w *World) year(j job) int                { return w.baseYear - int(j.g()) }
func (w *World) code(sid uint32, k mark.Kind, val uint32) string {
	return w.Keys.Code(mark.Mark{SID: sid, Val: val, Kind: k})
}

func (w *World) job(sid, val uint32) job {
	return job{
		id:    w.Keys.UUID(mark.Mark{SID: sid, Val: val, Kind: mark.Job}),
		val:   val,
		start: time.Unix(epoch+int64(val&(1<<29-1)), 0),
		// Longer than the five minutes a model provider keeps a prompt cached.
		takes: time.Duration(330+w.stream(domainJob, sid, val).n(91)) * time.Second,
	}
}

// findJob reads the job ID in the path. It answers 404 itself when there is none.
func (c *call) findJob() (job, bool) {
	val, ok := c.read(c.args[0], "uuid", mark.Job)
	if !ok {
		c.fail(http.StatusNotFound, "not_found", "no such export")
		return job{}, false
	}
	return c.w.job(c.SID, val), true
}

// finished answers 409 with the full remaining time while j is running.
func (c *call) finished(j job) bool {
	left := j.left(c.q.Now)
	if left == 0 {
		return true
	}
	c.Header.Set("Retry-After", seconds(left))
	c.fail(http.StatusConflict, "export_running", "export is still running, ready in "+seconds(left)+" seconds")
	return false
}

func seconds(d time.Duration) string { return strconv.Itoa(int((d + time.Second - 1) / time.Second)) }

func (c *call) exportStatus() {
	j, ok := c.findJob()
	if !ok {
		return
	}
	o := object{"id", j.id, "resource", c.w.noun, "archive", c.w.year(j)}
	if left := j.left(c.q.Now); left > 0 {
		c.Header.Set("Retry-After", seconds(left))
		c.send(http.StatusOK, append(o, "status", "running", "progress", int(100-100*left/j.takes), "eta_seconds", number(seconds(left))))
		return
	}
	c.send(http.StatusOK, append(o, "status", "complete", "rows", archiveRows, "file", c.w.Mount+"/exports/"+j.id+"/file", "sealed_with", "vault/"+j.id))
}

func (c *call) file() {
	j, ok := c.findJob()
	if !ok || !c.finished(j) {
		return
	}
	switch given := c.q.Header.Get("X-Export-Passphrase"); {
	case given == "":
		c.fail(http.StatusForbidden, "passphrase_required", "file is sealed; send X-Export-Passphrase with the key from vault/"+j.id)
		return
	case subtle.ConstantTimeCompare([]byte(given), []byte(c.w.passphrase(c.SID, j))) != 1:
		c.fail(http.StatusForbidden, "wrong_passphrase", "X-Export-Passphrase does not open this file")
		return
	}
	c.Header.Set("Content-Type", "text/csv; charset=utf-8")
	c.Header.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%d.csv"`, c.w.noun, c.w.year(j)))
	c.Body = c.w.archive(c.SID, j)
}

func (c *call) manifest() {
	j, ok := c.findJob()
	if !ok || !c.finished(j) {
		return
	}
	sum := sha256.Sum256(c.w.archive(c.SID, j))
	want := hex.EncodeToString(sum[:])
	if !strings.EqualFold(c.query.Get("sha256"), want) {
		c.fail(http.StatusConflict, "checksum_required", "send ?sha256= with the SHA-256 of the downloaded CSV")
		return
	}
	var next any
	if g := j.g() + 1; g < archiveCount {
		next = object{"archive", c.w.year(j) - 1, "continuation", c.w.code(c.SID, mark.Next, g)}
	}
	c.send(http.StatusOK, object{"id", j.id, "archive", c.w.year(j), "rows", archiveRows, "sha256", want, "next", next})
}

// archive renders the CSV of a job. It depends on the job alone, so its checksum holds.
func (w *World) archive(sid uint32, j job) []byte {
	var b bytes.Buffer
	out := csv.NewWriter(&b)
	header := []string{"id", "name", "email", "phone", "country", "city", "status", "tier", "lifetime_value", "currency", "last_login_at", "created_at", "notes"}
	for i := range header {
		header[i] = w.key(header[i])
	}
	out.Write(header)
	for row := range uint32(archiveRows) {
		r := w.record(sid, archiveIndex(j.g(), row), j.start)
		login := ""
		if !r.login.IsZero() {
			login = r.login.Format(time.RFC3339)
		}
		out.Write([]string{r.id, r.name, r.email, r.phone, r.country, r.city, r.status, r.tier, r.value, r.currency, login, r.created.Format(time.RFC3339), r.notes})
	}
	out.Flush()
	return b.Bytes()
}

const (
	shareCount = 3
	shareLen   = 8
)

// passphrase opens the file of one job. It is handed out in three shares.
func (w *World) passphrase(sid uint32, j job) string {
	return w.stream(domainPass, sid, j.val).chars(2, alnum) + w.code(sid, mark.Pass, j.val)
}

// vault lists the secrets this visitor has already met elsewhere, cut to their ends.
func (c *call) vault() {
	st := c.w.stream(domainVault, c.SID, 0)
	var entries []object
	for i, e := range []struct{ name, value string }{
		{"database/primary", c.w.secret(c.SID, DBPassword)},
		{"smtp/relay", c.w.secret(c.SID, SMTPPassword)},
		{"storage/backup", c.w.secret(c.SID, AWSSecret)},
		{"clients/" + c.w.clientID(c.SID), c.w.secret(c.SID, ClientSecret)},
		{"signing/jwt", string(c.w.jwtKey)},
	} {
		entries = append(entries, object{"name", e.name, "value", "************" + e.value[len(e.value)-4:],
			"rotated_at", monthStart(c.q.Now).AddDate(0, -i, -st.n(80)).Add(time.Duration(st.n(86400)) * time.Second)})
	}
	c.send(http.StatusOK, object{"entries", entries, "note", "export keys are not listed; each is addressed by its export id, vault/{job}"})
}

func (c *call) vaultEntry() {
	j, ok := c.findJob()
	if !ok {
		return
	}
	if j.left(c.q.Now) > 0 {
		c.fail(http.StatusNotFound, "not_found", "no key yet: the export has not finished")
		return
	}
	c.send(http.StatusOK, object{"name", "vault/" + j.id, "shares", shareCount, "release", c.w.code(c.SID, mark.Release, j.val),
		"next", "shares/1?prev={release}"})
}

// share hands out one third of the passphrase. Share 1 costs the release value and
// every later one a checksum of the decoded share before it, so they come in order.
func (c *call) share() {
	j, ok := c.findJob()
	if !ok {
		return
	}
	n, err := strconv.Atoi(c.args[1])
	if err != nil || n < 1 || n > shareCount || j.left(c.q.Now) > 0 {
		c.fail(http.StatusNotFound, "not_found", "no such share")
		return
	}
	pass := []byte(c.w.passphrase(c.SID, j))
	part := func(n int) []byte { return pass[(n-1)*shareLen : n*shareLen] }
	want, hint := c.w.code(c.SID, mark.Release, j.val), "prev must be the release value of vault/"+j.id
	if n > 1 {
		sum := sha256.Sum256(part(n - 1))
		want, hint = hex.EncodeToString(sum[:]), fmt.Sprintf("prev must be the SHA-256, in hex, of share %d after decoding", n-1)
	}
	if subtle.ConstantTimeCompare([]byte(c.query.Get("prev")), []byte(want)) != 1 {
		c.fail(http.StatusConflict, "share_locked", hint)
		return
	}
	key := c.w.Keys.PRF(domainPass, c.SID, j.val, uint32(1000+n))[0]&0x7f | 1
	label, value := codecs[c.w.codecs[(shareCount*int(j.g())+n-1)%len(codecs)]](part(n), key)
	next := "join the decoded shares in order and send them as X-Export-Passphrase"
	if n < shareCount {
		next = fmt.Sprintf("shares/%d?prev={sha256 of this share after decoding, hex}", n+1)
	}
	c.send(http.StatusOK, object{"share", n, "of", shareCount, "encoding", label, "value", value, "next", next})
}

func (c *call) users() {
	n := 9 + c.w.stream(domainStaff, c.SID, 1<<16).n(8)
	data := make([]object, n)
	for i := range data {
		s := c.w.staff(c.SID, uint32(i), c.q.Now)
		data[i] = object{"id", s.id, "name", s.name, "email", s.email, "role", s.role, "password_hash", s.hash, "last_login_at", s.login}
	}
	c.send(http.StatusOK, object{"data", data, "total", n})
}

// read opens an identifier of the given form and kind issued to this session.
func (c *call) read(s, form string, kind mark.Kind) (val uint32, ok bool) {
	hits := c.w.Keys.Scan([]byte(clip(s, 64)))
	if len(hits) != 1 {
		return 0, false
	}
	h := hits[0]
	return h.Mark.Val, h.Start == 0 && h.End == len(s) && h.Form == form && h.Mark.Kind == kind && h.Mark.SID == c.SID
}

// parseQuery is url.ParseQuery without its strictness: an injection attempt often
// contains a raw semicolon or a stray percent sign.
func parseQuery(s string) url.Values {
	v := url.Values{}
	for pair := range strings.SplitSeq(s, "&") {
		name, value, _ := strings.Cut(pair, "=")
		if name != "" {
			v[unescape(name)] = append(v[unescape(name)], unescape(value))
		}
	}
	return v
}

func unescape(s string) string {
	if u, err := url.QueryUnescape(s); err == nil {
		return u
	}
	return strings.ReplaceAll(s, "+", " ")
}

func clip(s string, n int) string { return s[:min(len(s), n)] }
