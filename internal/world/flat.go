package world

import (
	"bytes"
	"embed"
	"strings"
	"text/template"
	"time"

	"github.com/Arastaci/botnip/internal/mark"
)

// Flat is one bait file at a fixed path of the site.
type Flat struct {
	Family, Path string
	Type         string // Content-Type
	Secret       bool   // the body holds leaked credentials
	route        uint8  // position in the route table
	tmpl         string
}

const (
	typeText     = "text/plain; charset=utf-8"
	typeJSON     = "application/json; charset=utf-8"
	typeActuator = "application/vnd.spring-boot.actuator.v3+json"
)

// Route numbers are sealed into Page marks and quoted in reports. Append only; the
// API endpoints in api.go start at 64.
var (
	envFile   = &Flat{"env", "/.env", typeText, true, 1, "env"}
	envCopies = []*Flat{
		{"env", "/.env.local", typeText, true, 2, "env"},
		{"env", "/.env.production", typeText, true, 3, "env"},
		{"env", "/.env.bak", typeText, true, 4, "env"},
		{"env", "/.env.old", typeText, true, 5, "env"},
		{"env", "/.env.backup", typeText, true, 6, "env"},
	}
	gitConfig = &Flat{"git", "/.git/config", typeText, true, 7, "git-config"}
	gitHead   = &Flat{"git", "/.git/HEAD", typeText, false, 8, "git-head"}
	gitLog    = &Flat{"git", "/.git/logs/HEAD", typeText, false, 9, "git-log"}

	openapiFile = &Flat{"spec", "/openapi.json", typeJSON, false, 10, "spec"}
	swaggerFile = &Flat{"spec", "/swagger.json", typeJSON, false, 11, "spec"}
	specCopies  = []*Flat{
		{"spec", "/swagger/v1/swagger.json", typeJSON, false, 12, "spec"},
		{"spec", "/v3/api-docs", typeJSON, false, 13, "spec"},
		{"spec", "/v2/api-docs", typeJSON, false, 14, "spec"},
		{"spec", "/api-docs", typeJSON, false, 15, "spec"},
	}

	actuatorIndex = &Flat{"actuator", "/actuator", typeActuator, false, 16, "actuator"}
	actuatorEnv   = &Flat{"actuator", "/actuator/env", typeActuator, true, 17, "actuator-env"}
	actuatorEnvV1 = &Flat{"actuator", "/env", typeActuator, true, 18, "actuator-env"}

	configFile      = &Flat{"config", "/config.json", typeJSON, true, 19, "config"}
	appsettingsFile = &Flat{"dotnet", "/appsettings.json", typeJSON, true, 20, "appsettings"}
	webConfig       = &Flat{"dotnet", "/web.config", "text/xml; charset=utf-8", true, 21, "web-config"}
	metricsFile     = &Flat{"metrics", "/metrics", "text/plain; version=0.0.4; charset=utf-8", false, 22, "metrics"}
	oidcFile        = &Flat{"oidc", "/.well-known/openid-configuration", typeJSON, false, 23, "oidc"}

	dumpFile   = &Flat{"sql", "/backup.sql", "application/sql", true, 24, "sql"}
	dumpCopies = []*Flat{
		{"sql", "/dump.sql", "application/sql", true, 25, "sql"},
		{"sql", "/db.sql", "application/sql", true, 26, "sql"},
		{"sql", "/database.sql", "application/sql", true, 27, "sql"},
	}
	robotsFile = &Flat{"robots", "/robots.txt", typeText, false, 28, "robots"}
)

// Families lists the names that can be disabled. "api" is the chain under the mount.
var Families = []string{"env", "git", "spec", "actuator", "config", "dotnet", "metrics", "oidc", "sql", "robots", "api"}

// Flats returns this deployment's bait files.
func (w *World) Flats() []*Flat { return w.flats }

//go:embed tmpl
var files embed.FS

var templates = template.Must(template.ParseFS(files, "tmpl/*"))

// Render writes the visitor's copy of a bait file.
func (w *World) Render(f *Flat, sid uint32, now time.Time) []byte {
	return w.render(f.tmpl, view{w: w, sid: sid, now: now.UTC(), route: f.route, Path: f.Path})
}

// Static reports whether the file would come from disk through a file server, which
// says when it changed. Generated answers such as /metrics do not.
func (f *Flat) Static() bool {
	switch f.Family {
	case "env", "git", "sql", "config", "dotnet", "robots":
		return true
	}
	return false
}

// Modified is when a static bait file last changed: on the last night of the previous
// month, after every date written in it, and the same for every visitor.
func (w *World) Modified(f *Flat, now time.Time) time.Time {
	start := monthStart(now)
	st := w.stream(domainModified, uint32(f.route), uint32(start.Unix()/86400))
	return start.Add(-20*time.Hour + time.Duration(st.n(18*3600))*time.Second)
}

// RequestID stands in for the request ID the application put on its refusal. n makes
// it unique.
func (w *World) RequestID(f *Flat, sid, n uint32) string { return w.pageID(sid, f.route, n) }

func (w *World) pageID(sid uint32, route uint8, n uint32) string {
	return w.Keys.UUID(mark.Mark{SID: sid, Val: uint32(route)<<24 | n&0xffffff, Kind: mark.Page})
}

func (w *World) render(name string, v view) []byte {
	var b bytes.Buffer
	if err := templates.ExecuteTemplate(&b, name, v); err != nil {
		panic(err) // unreachable: templates take no visitor input and tests render each one
	}
	return b.Bytes()
}

// view is what a template can say.
type view struct {
	w     *World
	sid   uint32
	now   time.Time
	route uint8
	Path  string
}

// ID is the document's own mark. It ties a quoted body to the path it came from.
func (v view) ID() string {
	return v.w.pageID(v.sid, v.route, 0)
}

func (v view) Base() string     { return v.w.base }
func (v view) Mount() string    { return v.w.Mount }
func (v view) API() string      { return v.w.base + v.w.Mount }
func (v view) Slug() string     { return v.w.Slug }
func (v view) DB() string       { return strings.ReplaceAll(v.w.Slug, "-", "_") }
func (v view) Noun() string     { return v.w.noun }
func (v view) One() string      { return v.w.one }
func (v view) Low() string      { return v.w.low }
func (v view) High() string     { return v.w.high }
func (v view) Version() string  { return v.w.version }
func (v view) Postgres() string { return v.w.postgres }
func (v view) Region() string   { return v.w.region }
func (v view) Newest() int      { return v.w.baseYear }
func (v view) Oldest() int      { return v.w.baseYear - archiveCount + 1 }
func (v view) ClientID() string { return v.w.clientID(v.sid) }

// K spells a JSON key the way this deployment's API does.
func (v view) K(key string) string { return v.w.key(key) }

func (v view) Title() string {
	return map[string]string{
		"BACKOFFICE": "Back Office", "INTERNAL_API": "Internal", "OPS_API": "Operations", "STAFF_API": "Staff", "PLATFORM": "Platform",
	}[v.w.prefix]
}

// Prefix starts the names of the API client's variables, URLVar is the one for its address.
func (v view) Prefix() string { return v.w.prefix }
func (v view) URLVar() string { return strings.TrimSuffix(v.w.prefix, "_API") + "_API_URL" }

func (v view) DBPassword() string   { return v.w.secret(v.sid, DBPassword) }
func (v view) SMTPPassword() string { return v.w.secret(v.sid, SMTPPassword) }
func (v view) AWSKeyID() string     { return v.w.secret(v.sid, AWSKeyID) }
func (v view) AWSSecret() string    { return v.w.secret(v.sid, AWSSecret) }
func (v view) ClientSecret() string { return v.w.secret(v.sid, ClientSecret) }
func (v view) GitPassword() string  { return v.w.secret(v.sid, GitPassword) }

type variable struct{ Name, Value string }

func (v view) Vendors() []variable {
	var out []variable
	for _, s := range v.w.vendors {
		out = append(out, variable{vendorVars[s], v.w.secret(v.sid, s)})
	}
	return out
}

// EnvCopy and SpecCopy are the variants this deployment serves.
func (v view) EnvCopy() string { return v.w.flats[1].Path[1:] }

// Date returns the given number of days before the start of the month.
func (v view) Date(days int) string {
	st := v.w.stream(domainCommit, v.sid, uint32(1000+days))
	return monthStart(v.now).AddDate(0, 0, -days).Add(time.Duration(st.n(86400)) * time.Second).Format("2006-01-02 15:04:05")
}

type commit struct {
	Old, New, Name, Email, Message string
	Unix                           int64
}

// Commits is the reflog, oldest first.
func (v view) Commits() []commit {
	messages := []string{
		"commit (initial): import from subversion",
		"commit: read settings from .env",
		"commit: " + strings.ToLower(v.Title()) + " client: use client_credentials instead of basic auth",
		"commit: publish API docs at /openapi.json",
		"commit: fix rounding in invoice totals",
		"commit: rotate deploy password",
		"commit: keep previous settings in " + v.EnvCopy() + " until the migration is done",
		"commit: nightly export: retry when the archive is locked",
		"commit: remove .env from version control",
		"commit: cache product listing for 60s",
	}
	out := make([]commit, len(messages))
	old := strings.Repeat("0", 40)
	at := monthStart(v.now).AddDate(0, 0, -430)
	for i, m := range messages {
		st := v.w.stream(domainCommit, v.sid, uint32(i))
		who := v.w.staff(v.sid, uint32(st.n(3)), v.now)
		at = at.Add(time.Duration(6*24*3600+st.n(35*24*3600)) * time.Second)
		id := st.chars(40, hexits)
		out[i] = commit{old, id, who.name, who.email, m, at.Unix()}
		old = id
	}
	return out
}

// traffic is one counter of the metrics page.
type traffic struct {
	Method, Handler, Code string
	Count                 int64
}

const deployEvery = 11 * 24 * 3600

// started is the time of the last deployment, as a metrics page would show it.
func (v view) started() int64 {
	offset := int64(v.w.stream(domainMetric, 0, 0).n(deployEvery))
	return (v.now.Unix()-offset)/deployEvery*deployEvery + offset
}

func (v view) Started() int64 { return v.started() }

// CPU and Memory move between two fetches, as they do on a live process.
func (v view) CPU() float64 { return float64((v.now.Unix()-v.started())*37/10) / 100 }
func (v view) Memory() int64 {
	return 148<<20 + int64(v.w.stream(domainMetric, 1, uint32(v.now.Unix()/15)).n(22<<20))&^4095
}

func (v view) Traffic() []traffic {
	up := v.now.Unix() - v.started()
	st := v.w.stream(domainMetric, 2, 0)
	m := v.w.Mount
	rows := []struct {
		traffic
		perDay int64
	}{
		{traffic{Method: "POST", Handler: m + "/auth/token", Code: "200"}, 96},
		{traffic{Method: "POST", Handler: m + "/auth/token", Code: "401"}, 3},
		{traffic{Method: "GET", Handler: m + "/" + v.w.noun, Code: "200"}, 2900},
		{traffic{Method: "GET", Handler: m + "/" + v.w.noun + "/{id}", Code: "200"}, 11400},
		{traffic{Method: "POST", Handler: m + "/exports", Code: "202"}, 24},
		{traffic{Method: "GET", Handler: m + "/exports/{job}/file", Code: "200"}, 22},
		{traffic{Method: "GET", Handler: m + "/vault", Code: "200"}, 31},
		{traffic{Method: "GET", Handler: m + "/vault", Code: "403"}, 7},
	}
	out := make([]traffic, len(rows))
	for i, r := range rows {
		out[i] = r.traffic
		out[i].Count = up*r.perDay*int64(70+st.n(60))/100/86400 + 1
	}
	return out
}
