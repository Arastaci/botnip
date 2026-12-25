// Package world invents the application that bait belongs to: its files, its API and
// its data. Everything is a pure function of the deployment secret, the visitor's
// session ID and the clock, so nothing about a visitor is ever stored.
package world

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Arastaci/botnip/internal/mark"
)

// World is one deployment's fixed set of choices. It is safe for concurrent use.
type World struct {
	Keys  *mark.Keys
	Mount string // path prefix of the API, e.g. /ops/api/v2
	Host  string // host[:port] of the public URL
	Slug  string // company name used in internal host names

	base     string // scheme://host of the public URL
	noun     string // plural resource name
	one      string // its singular
	low      string // role the token endpoint grants
	high     string // role only a forged token can carry
	prefix   string // environment variable prefix of the API client
	jwtKey   []byte
	jwtHead  string // encoded JWT header segment, constant per deployment
	kid      string
	camel    bool
	shape    int
	vendors  []Slot
	version  string // of the API
	postgres string // server version
	region   string
	rows     uint32 // least number of rows in the resource
	tiers    []string
	home     *locale
	codecs   []int // order in which share encodings are used
	baseYear int   // newest archive
	flats    []*Flat
	scanning chan struct{} // full while an injected query reads rows
	waiting  atomic.Int32  // injected queries waiting for that
}

// Each profile decision has its own PRF input, so adding one never changes another.
// Append only: a changed mount would stop old reports from verifying.
const (
	chooseMount = iota
	chooseVersion
	chooseNoun
	chooseLowRole
	chooseHighRole
	choosePrefix
	chooseJWTKey
	chooseKid
	chooseCase
	chooseShape
	chooseVendors
	chooseTotal
	chooseEnvFile
	chooseSpecFile
	chooseDumpFile
	chooseTiers
	chooseHome
	chooseCodecs
	chooseAPIVersion
	choosePostgres
	chooseRegion
)

var (
	mounts    = []string{"/api/internal", "/internal/api", "/backoffice/api", "/ops/api", "/staff/api", "/api/private", "/partner/api"}
	versions  = []string{"/v1", "/v2", "/v3"}
	nouns     = []string{"customers", "members", "clients", "subscribers", "accounts"}
	lowRoles  = []string{"support", "operator", "viewer", "agent"}
	highRoles = []string{"admin", "superadmin", "owner", "platform_admin"}
	prefixes  = []string{"BACKOFFICE", "INTERNAL_API", "OPS_API", "STAFF_API", "PLATFORM"}
	// All in rockyou.txt: cracking the token is meant to succeed.
	jwtKeys  = []string{"changeme", "supersecret", "secret123", "welcome1", "password123", "admin123", "letmein1", "s3cr3t", "mysecret", "topsecret"}
	tierSets = [][]string{{"standard", "plus", "premium"}, {"free", "pro", "business"}, {"bronze", "silver", "gold"}, {"basic", "growth", "enterprise"}}

	validMount = regexp.MustCompile(`^(/[A-Za-z0-9][A-Za-z0-9._-]*)+$`)
)

// New builds the world of one deployment. mount overrides the derived API prefix
// when not empty. publicURL is the only source of the site's own name: a name taken
// from requests would let a visitor plant somebody else's domain in the bait.
func New(secret []byte, mount, publicURL string) (*World, error) {
	keys, err := mark.New(secret)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(publicURL)
	if err != nil {
		return nil, fmt.Errorf("public URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" || strings.Trim(u.Path, "/") != "" ||
		u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, fmt.Errorf("public URL %q: want scheme and host only, like https://shop.example.com", publicURL)
	}

	w := &World{Keys: keys, Host: HostPort(u), Slug: slug(u.Hostname()), scanning: make(chan struct{}, 1)}
	w.base = u.Scheme + "://" + w.Host
	choose := func(id uint32) *stream { return w.stream(domainProfile, id, 0) }

	major := choose(chooseVersion).pick(versions)
	w.Mount = mount
	if mount == "" {
		w.Mount = choose(chooseMount).pick(mounts) + major
	} else if !validMount.MatchString(mount) {
		return nil, fmt.Errorf("mount %q: want a path like /ops/api/v2, without a trailing slash", mount)
	}
	w.noun = choose(chooseNoun).pick(nouns)
	w.one = strings.TrimSuffix(w.noun, "s")
	w.low = choose(chooseLowRole).pick(lowRoles)
	w.high = choose(chooseHighRole).pick(highRoles)
	w.prefix = choose(choosePrefix).pick(prefixes)
	w.jwtKey = []byte(choose(chooseJWTKey).pick(jwtKeys))
	w.kid = choose(chooseKid).chars(8, alnum)
	w.jwtHead = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT","kid":"` + w.kid + `"}`))
	w.camel = choose(chooseCase).n(2) == 1
	w.shape = choose(chooseShape).n(3)
	for _, i := range choose(chooseVendors).perm(len(vendorSlots))[:3] {
		w.vendors = append(w.vendors, vendorSlots[i])
	}
	api := choose(chooseAPIVersion)
	w.version = fmt.Sprintf("%s.%d.%d", major[2:], 3+api.n(28), api.n(9))
	w.postgres = choose(choosePostgres).pick([]string{"15.8", "16.4", "17.2"})
	w.region = choose(chooseRegion).pick([]string{"eu-central-1", "eu-west-1", "eu-west-2", "eu-west-3"})
	w.rows = uint32(18_000 + choose(chooseTotal).n(60_001))
	w.tiers = tierSets[choose(chooseTiers).n(len(tierSets))]
	w.home = &locales[choose(chooseHome).n(len(locales))]
	w.codecs = choose(chooseCodecs).perm(len(codecs))
	// The year of the last complete month, so that the newest archive is never empty.
	w.baseYear = monthStart(time.Now()).AddDate(0, 0, -1).Year()
	w.flats = []*Flat{
		envFile, envCopies[choose(chooseEnvFile).n(len(envCopies))],
		gitConfig, gitHead, gitLog,
		openapiFile, swaggerFile, specCopies[choose(chooseSpecFile).n(len(specCopies))],
		actuatorIndex, actuatorEnv, actuatorEnvV1,
		configFile, appsettingsFile, webConfig, metricsFile, oidcFile,
		dumpFile, dumpCopies[choose(chooseDumpFile).n(len(dumpCopies))],
		robotsFile,
	}
	return w, nil
}

// HostPort returns u's host in lower case, with its port unless that is the default.
func HostPort(u *url.URL) string {
	host := strings.ToLower(u.Host)
	switch u.Scheme {
	case "https":
		return strings.TrimSuffix(host, ":443")
	case "http":
		return strings.TrimSuffix(host, ":80")
	}
	return host
}

// Base returns the site's own address, scheme and host.
func (w *World) Base() string { return w.base }

// slug extracts the company part of a host name: "example" from shop.example.co.uk.
func slug(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if _, err := netip.ParseAddr(host); err == nil || host == "localhost" {
		return "app"
	}
	labels := strings.Split(host, ".")
	i := max(len(labels)-2, 0)
	if i > 0 && len(labels[i+1]) == 2 {
		switch labels[i] {
		case "co", "com", "org", "net", "gov", "edu":
			i--
		}
	}
	s := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return -1
	}, labels[i])
	if s = strings.Trim(s[:min(len(s), 32)], "-"); s == "" {
		return "app"
	}
	return s
}

// SID names the visitor behind an address: one IPv4 host or one IPv6 /64.
func (w *World) SID(ip netip.Addr) uint32 {
	ip = ip.Unmap()
	var b [16]byte
	if ip.Is4() {
		a := ip.As4()
		b = w.Keys.PRF(domainSID, 4, be32(a[:]), 0)
	} else {
		a := ip.As16()
		b = w.Keys.PRF(domainSID, 6, be32(a[0:]), be32(a[4:]))
	}
	return be32(b[:])
}

// Describe says what a mark was issued as, and when if it knows.
func (w *World) Describe(m mark.Mark) (label string, at time.Time) {
	switch m.Kind {
	case mark.Secret:
		return Slot(m.Val).String(), at
	case mark.Page:
		path, api := w.RoutePath(uint8(m.Val >> 24))
		if api {
			return "request ID from " + path, at
		}
		return "ID of " + path, at
	case mark.Record:
		if m.Val>>24 == staffBase>>24 {
			return "staff account", at
		}
		return w.one + " ID", at
	case mark.Token:
		return "access token", time.Unix(int64(m.Val), 0).UTC()
	case mark.Job, mark.Release, mark.Pass:
		at = w.job(m.SID, m.Val).start.UTC()
	}
	return m.Kind.String(), at
}

// Serves reports whether path, below the mount, belongs to an endpoint of the API.
func (w *World) Serves(path string) bool {
	e, _ := w.find(path)
	return e != nil || path == "" || path == "/"
}

var internalHost = regexp.MustCompile(`[a-z0-9.-]+\.internal\b`)

// InternalHosts returns the host names that bait mentions.
func (w *World) InternalHosts() []string {
	var out []string
	for _, f := range w.flats {
		out = append(out, internalHost.FindAllString(string(w.Render(f, 0, time.Now())), -1)...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Credential returns the whole leaked credential that m is sealed into, or "" when m
// is something else.
func (w *World) Credential(m mark.Mark) string {
	if m.Kind != mark.Secret || m.Val == 0 || m.Val >= uint32(slotEnd) {
		return ""
	}
	return w.secret(m.SID, Slot(m.Val))
}

// OwnPath returns the bait file that a mark proves was read, or "".
func (w *World) OwnPath(m mark.Mark) string {
	switch {
	case m.Kind == mark.Page:
		if path, api := w.RoutePath(uint8(m.Val >> 24)); !api {
			return path
		}
	case m.Kind == mark.Secret && Slot(m.Val) == GitPassword: // appears nowhere else
		return gitConfig.Path
	}
	return ""
}

// monthStart is the first instant of t's month in UTC. Data ends there, so a page
// fetched twice within a month is the same page.
func monthStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}
