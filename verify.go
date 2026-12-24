package botnip

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Arastaci/botnip/internal/world"
)

// Verdict says how much of a report rests on bait. It is also the CLI's exit code.
type Verdict int

const (
	NoBait      Verdict = 0  // nothing in the report comes from here
	Proven      Verdict = 10 // it quotes bait and cites nothing else
	ProvenMixed Verdict = 11 // it quotes bait and also cites things to check
	PathsOnly   Verdict = 12 // it cites bait paths but quotes no value that proves it
)

// Finding is one bait value quoted in a report.
type Finding struct {
	Form     string    // uuid, base62, aws-key-id, bcrypt or jwt
	Label    string    // what it was issued as
	Redacted string    // first and last characters
	SID      string    // session it was issued to
	At       time.Time // when, if the value says so
}

// Report is the result of Verify.
type Report struct {
	Verdict   Verdict
	Findings  []Finding
	BaitPaths []string // cited paths proven to be bait, or merely known as bait under PathsOnly
	Review    []string // cited paths and URLs that nothing proves to be bait
}

// Verify checks a vulnerability report against this deployment's marks. hosts are
// further names of the site, besides the public URL's.
//
// It must never talk anyone out of a real finding: a bait value proves only the bait
// path it belongs to, and everything else the report cites is listed for review.
func (e *Engine) Verify(text []byte, hosts []string) Report {
	var r Report
	own := map[string]bool{} // files whose own mark is quoted
	secret := false
	rest := string(text)
	for _, h := range e.world.Keys.Scan(text) {
		label, at := e.world.Describe(h.Mark)
		value := string(text[h.Start:h.End])
		if s := e.world.Credential(h.Mark); s != "" {
			secret, value = true, s
		}
		f := Finding{h.Form, label, redact(value), sidString(h.Mark.SID), at}
		if !slices.Contains(r.Findings, f) {
			r.Findings = append(r.Findings, f)
			if strings.Contains(value, "/") { // AWS secrets and bcrypt hashes do; that is no path
				rest = strings.ReplaceAll(rest, value, " ")
			}
		}
		if path := e.world.OwnPath(h.Mark); path != "" {
			own[path] = true
		}
	}
	marked := len(r.Findings) > 0

	cited := e.cited(rest, hosts, marked)
	leaky := 0 // cited files that hold secrets
	for _, c := range cited {
		if f := e.flats[c.path]; f != nil && f.Secret {
			leaky++
		}
	}
	var known []string // bait paths nothing proves
	for _, c := range cited {
		f, api := e.flats[c.path], e.belowMount(c.path)
		switch {
		case own[c.path], f != nil && f.Secret && secret && leaky == 1, api && marked:
			r.BaitPaths = append(r.BaitPaths, c.path)
		case f != nil, api:
			known = append(known, c.path)
		default:
			r.Review = append(r.Review, c.text)
		}
	}
	switch {
	case marked:
		r.Review = append(known, r.Review...)
		if r.Verdict = Proven; len(r.Review) > 0 {
			r.Verdict = ProvenMixed
		}
	case len(known) > 0:
		r.Verdict, r.BaitPaths = PathsOnly, known
	}
	return r
}

func redact(s string) string {
	if len(s) <= 12 {
		return s
	}
	return s[:4] + "…" + s[len(s)-4:]
}

// citation is one place a report points at.
type citation struct {
	text string // as shown for review
	path string // on this site, without query; "" elsewhere
}

const notInPath = "[^\\s\"'<>`|\\\\]"

var (
	urlForm = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://` + notInPath + `+`)
	// A path starts a word, or follows a shell variable that stands for the site.
	pathForm = regexp.MustCompile(`(?:^|[^A-Za-z0-9._~%/<]|\$[A-Za-z_][A-Za-z0-9_]*)(/` + notInPath + `*)`)
	// What a path can continue with: neither a // comment nor the end of an XML tag.
	pathStart = regexp.MustCompile(`^/(?:$|[A-Za-z0-9._~%{$:@*?#-])`)
)

// Sites that reports cite for background.
var references = []string{"owasp.org", "cwe.mitre.org", "cve.org", "nvd.nist.gov", "first.org", "portswigger.net",
	"developer.mozilla.org", "rfc-editor.org", "wikipedia.org", "github.com"}

// cited lists the distinct places text points at, in order.
func (e *Engine) cited(text string, hosts []string, marked bool) []citation {
	site := []string{e.world.Host}
	for _, h := range hosts {
		site = append(site, strings.ToLower(strings.TrimSpace(h)))
	}
	var out []citation
	add := func(c citation) {
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	onSite := func(target string) {
		path, rest := target, ""
		if i := strings.IndexAny(target, "?#"); i >= 0 {
			path, rest = target[:i], target[i:]
		}
		if u, err := url.PathUnescape(path); err == nil {
			path = u
		}
		if path != "/" && path != "" {
			add(citation{path, path})
		} else if len(rest) > 1 { // the start page itself, probed with a query
			add(citation{clip(target, 200), "/"})
		}
	}
	text = urlForm.ReplaceAllStringFunc(text, func(raw string) string {
		raw = trimProse(raw)
		u, err := url.Parse(raw)
		if err != nil {
			add(citation{text: clip(raw, 200)})
			return " "
		}
		switch internal := e.world.Slug + ".internal"; {
		case slices.Contains(site, world.HostPort(u)):
			u.Scheme, u.Host, u.User = "", "", nil
			onSite(u.String())
		case marked && under(u.Hostname(), internal):
		case slices.ContainsFunc(references, func(ref string) bool { return under(u.Hostname(), ref) }):
		default:
			add(citation{text: clip(raw, 200)})
		}
		return " "
	})
	for _, host := range site { // the site's name without a scheme
		text = strings.ReplaceAll(text, host+"/", " /")
	}
	for _, m := range pathForm.FindAllStringSubmatch(text, -1) {
		path := m[1]
		if i := strings.IndexAny(path, "[]()?#"); i >= 0 && path[i] != '?' && path[i] != '#' {
			path = path[:i] // the rest is markup, as in [/a](…)
		}
		if path = trimProse(path); pathStart.MatchString(path) {
			onSite(path)
		}
	}
	return out
}

func under(host, domain string) bool {
	host = strings.ToLower(host)
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// trimProse cuts punctuation that belongs to the sentence or the markup around a path.
func trimProse(s string) string {
	for s != "" {
		last := s[len(s)-1]
		switch last {
		case '.', ',', ';', ':', '!', '*', '_':
		case ')', ']', '}':
			opening := map[byte]string{')': "(", ']': "[", '}': "{"}[last]
			if strings.Count(s, opening) >= strings.Count(s, string(last)) {
				return s
			}
		default:
			return s
		}
		s = s[:len(s)-1]
	}
	return s
}
