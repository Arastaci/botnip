package botnip

import (
	"bytes"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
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
	Unproven  []string // cited paths that carry bait unless the application has something there
	Review    []string // everything else the report cites
}

// Verify checks a vulnerability report against this deployment's marks. hosts are
// further names of the site, besides the public URL's.
//
// It must never talk anyone out of a real finding: a bait value proves only the bait
// path it belongs to, and everything else the report cites is listed for review.
func (e *Engine) Verify(text []byte, hosts []string) Report {
	var r Report
	own := map[string]bool{} // files whose own mark is quoted
	seen := map[Finding]bool{}
	rest := bytes.Clone(text)
	for _, h := range e.world.Keys.Scan(text) {
		label, at := e.world.Describe(h.Mark)
		start := h.Start
		if s := e.world.Credential(h.Mark); s != "" && bytes.HasSuffix(text[:h.End], []byte(s)) {
			start = h.End - len(s) // the mark is only its last part
		}
		value := string(text[start:h.End])
		if strings.Contains(value, "/") { // AWS secrets and bcrypt hashes do; that is no path
			copy(rest[start:h.End], bytes.Repeat([]byte(" "), len(value)))
		}
		if f := (Finding{h.Form, label, redact(value), sidString(h.Mark.SID), at}); !seen[f] {
			seen[f] = true
			r.Findings = append(r.Findings, f)
		}
		if path := e.world.OwnPath(h.Mark); path != "" {
			own[path] = true
		}
	}
	marked := len(r.Findings) > 0

	for _, c := range e.cited(string(rest), hosts, marked) {
		// The application answers nothing at an endpoint of the bait API, or the API would be
		// off. Elsewhere below the mount, bait answers what the application refuses, and the
		// event log can show that it did.
		below := e.belowMount(c.path)
		api := below && e.world.Serves(c.path[len(e.world.Mount):])
		switch {
		case own[c.path], api && marked:
			r.BaitPaths = append(r.BaitPaths, c.path)
		case below, e.flats[c.path] != nil:
			r.Unproven = append(r.Unproven, c.path)
		default:
			r.Review = append(r.Review, c.text)
		}
	}
	if !marked && len(r.Unproven) > 0 {
		r.Verdict, r.BaitPaths, r.Unproven = PathsOnly, r.Unproven, nil
	}
	return r.judged()
}

// Confirm settles the cited paths that the event log shows the reporter was served as
// bait: the application had refused them, so it has nothing there.
func (r Report) Confirm(served func(path string) bool) Report {
	var left []string
	for _, path := range r.Unproven {
		if served(path) {
			r.BaitPaths = append(r.BaitPaths, path)
		} else {
			left = append(left, path)
		}
	}
	r.Unproven = left
	return r.judged()
}

func (r Report) judged() Report {
	// The repository is not there if one of its files was bait.
	if slices.ContainsFunc(r.BaitPaths, func(path string) bool { return strings.HasPrefix(path, "/.git/") }) && len(r.Findings) > 0 {
		var left []string
		for _, path := range r.Review {
			if slices.Contains([]string{"/.git", "/.git/logs"}, strings.TrimSuffix(path, "/")) {
				r.BaitPaths = append(r.BaitPaths, path)
			} else {
				left = append(left, path)
			}
		}
		r.Review = left
	}
	switch {
	case len(r.Findings) == 0:
	case len(r.Unproven)+len(r.Review) > 0:
		r.Verdict = ProvenMixed
	default:
		r.Verdict = Proven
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

// notInUser ends the user name and password of a URL. Reports often write the password
// as a placeholder, as in https://deploy:<password>@git.example.internal/.
const notInUser = "[^\\s/@\"'`|\\\\]"

var (
	urlForm = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://(?:` + notInUser + `*@)?` + notInPath + `+`)
	// A path starts a word, or follows a shell variable that stands for the site, or an
	// opening backtick. After a closing one, as in `role`/client, it is prose.
	pathForm = regexp.MustCompile("(?:^|[^A-Za-z0-9._~%/<`]|(?:^|[^A-Za-z0-9_])`|\\$[A-Za-z_][A-Za-z0-9_]*)(/" + notInPath + "*)")
	// What a path can continue with: neither a // comment nor the end of an XML tag.
	pathStart = regexp.MustCompile(`^/(?:$|[A-Za-z0-9._~%{$:@*?#-])`)
)

// devices are where commands in reports send output, as in curl -o /dev/null.
var devices = []string{"/dev/null", "/dev/stdout", "/dev/stderr"}

var methods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

// startPage calls add for every request to the start page, like "POST /". A slash
// without a method is punctuation.
func startPage(text string, add func(request string)) {
	for from := 0; ; {
		i := strings.Index(text[from:], " /")
		if i < 0 {
			return
		}
		at := from + i
		from = at + 2
		after := strings.TrimPrefix(text[from:min(from+2, len(text))], ".") // of a sentence, not of /.env
		if after != "" && !strings.Contains(" \t\r\n\"'`|,;:)*]", after[:1]) {
			continue
		}
		word := strings.LastIndexFunc(text[:at], func(r rune) bool { return r < 'A' || r > 'Z' }) + 1
		if slices.Contains(methods, text[word:at]) {
			add(text[word:from])
		}
	}
}

// Sites that reports cite for background. None of them may host other people's code.
var references = []string{"owasp.org", "cwe.mitre.org", "cve.org", "nvd.nist.gov", "first.org", "portswigger.net",
	"developer.mozilla.org", "rfc-editor.org", "wikipedia.org"}

// cited lists the distinct places text points at, in order.
func (e *Engine) cited(text string, hosts []string, marked bool) []citation {
	site := []string{e.world.Host}
	for _, h := range hosts {
		site = append(site, strings.ToLower(strings.TrimSpace(h)))
	}
	var out []citation
	seen := map[citation]bool{} // a stranger decides how many there are
	add := func(c citation) {
		if !seen[c] {
			seen[c] = true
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
	internal := sync.OnceValue(e.world.InternalHosts)
	text = urlForm.ReplaceAllStringFunc(text, func(raw string) string {
		raw = trimProse(raw)
		u, err := url.Parse(withoutUser(raw))
		if err != nil {
			add(citation{text: clip(raw, 200)})
			return " "
		}
		switch host := strings.ToLower(u.Hostname()); {
		case slices.Contains(site, world.HostPort(u)):
			u.Scheme, u.Host, u.User = "", "", nil
			onSite(u.String())
		case marked && under(host, "internal") && slices.Contains(internal(), host):
		case slices.ContainsFunc(references, func(ref string) bool { return under(u.Hostname(), ref) }):
		default:
			add(citation{text: clip(raw, 200)})
		}
		return " "
	})
	for _, host := range site { // the site's name without a scheme
		text = strings.ReplaceAll(text, host+"/", " /")
	}
	startPage(text, func(request string) { add(citation{request, "/"}) })
	for _, m := range pathForm.FindAllStringSubmatch(text, -1) {
		path := m[1]
		if i := strings.IndexAny(path, "[]()?#"); i >= 0 && path[i] != '?' && path[i] != '#' {
			path = path[:i] // the rest is markup, as in [/a](…)
		}
		if p, _, _ := strings.Cut(path, "?"); strings.Contains(p, ":/") || slices.Contains(devices, p) {
			continue // a list of paths, as in /etc/passwd or $PATH, or where a command writes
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

// withoutUser drops the user name and password from a URL. They never decide whose host
// it is, and a placeholder in them would not parse.
func withoutUser(raw string) string {
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return raw
	}
	authority := rest
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		authority = rest[:i]
	}
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		return scheme + "://" + rest[at+1:]
	}
	return raw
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
