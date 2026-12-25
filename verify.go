package botnip

import (
	"bytes"
	"net/netip"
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
	PathsOnly   Verdict = 12 // it cites bait, but nothing that proves it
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
	Internal  []string // cited addresses of internal hosts that the bait names; real only if you run hosts by those names
	marked    bool     // a finding proves itself, which an AWS key ID does not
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
	marked := false // by a value nobody else can make: one AWS key ID gives away how to make more
	for _, h := range e.world.Keys.Scan(text) {
		marked = marked || h.Form != "aws-key-id"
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

	for _, c := range e.cited(string(rest), hosts, marked) {
		// The application answers nothing at an endpoint of the bait API while the API is on:
		// it goes off when the application answers below the mount. Elsewhere below the mount,
		// and anywhere below it once it is off, bait answers what the application refuses, and
		// the event log can show that it did.
		below := !e.noAPI && e.mounted(c.path)
		api := below && !e.apiOff.Load() && e.world.Serves(c.path[len(e.world.Mount):])
		switch {
		case c.internal:
			r.Internal = append(r.Internal, c.text)
		case own[c.path], api && marked:
			r.BaitPaths = append(r.BaitPaths, c.path)
		case below, e.flats[c.path] != nil:
			r.Unproven = append(r.Unproven, c.path)
		default:
			r.Review = append(r.Review, c.text)
		}
	}
	if !marked && len(r.Unproven)+len(r.Findings) > 0 {
		r.Verdict, r.BaitPaths, r.Unproven = PathsOnly, r.Unproven, nil
	}
	r.marked = marked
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
	if slices.ContainsFunc(r.BaitPaths, func(path string) bool { return strings.HasPrefix(path, "/.git/") }) && r.marked {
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
	case !r.marked:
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
	text     string // as shown for review
	path     string // on this site, without query; "" elsewhere
	internal bool   // on an internal host that the bait names
}

const notInPath = "[^\\s\"'<>`|\\\\]"

// notInUser ends the user name and password of a URL. Reports often write the password
// as a placeholder, as in https://deploy:<password>@git.example.internal/.
const notInUser = "[^\\s/@\"'`|\\\\]"

var (
	urlForm = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://(?:` + notInUser + `*@)?` + notInPath + `+`)
	// A host without a scheme, as in admin.example.com/login or 10.0.0.5:8080/, starts a
	// word. isHost tells whether the word is one.
	bareForm = regexp.MustCompile(`(?:^|[^A-Za-z0-9._~%/@-])((?:[A-Za-z0-9-]+\.)*[A-Za-z0-9-]+(?::[0-9]{1,5})?|\[[0-9A-Fa-f:.]+\](?::[0-9]{1,5})?)(/` + notInPath + `*)`)
	// A path starts a word, or follows a shell variable that stands for the site, or an
	// opening backtick. After a closing one, as in `role`/client, it is prose.
	pathForm = regexp.MustCompile("(?:^|[^A-Za-z0-9._~%/<`]|(?:^|[^A-Za-z0-9_])`|\\$[A-Za-z_][A-Za-z0-9_]*)(/" + notInPath + "*)")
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
	// onSite adds target, a path on this site with its query. The start page counts only
	// with a query, or as shown when the text goes on from it, as in /'OR'1'='1.
	onSite := func(target, shown string) {
		path, rest := target, ""
		if i := strings.IndexAny(target, "?#"); i >= 0 {
			path, rest = target[:i], target[i:]
		}
		if u, err := url.PathUnescape(path); err == nil {
			path = u
		}
		switch {
		case path != "/" && path != "":
			add(citation{text: path, path: path})
		case len(rest) > 1:
			add(citation{text: clip(target, 200), path: "/"})
		case shown != "":
			add(citation{text: clip(shown, 200), path: "/"})
		}
	}
	internal := sync.OnceValue(e.world.InternalHosts)
	// place adds an address with a host: written as in the text, parsed from raw, and
	// followed by more.
	place := func(written, raw, more string) {
		u, err := url.Parse(withoutUser(raw))
		if err != nil {
			add(citation{text: clip(written, 200)})
			return
		}
		switch host := strings.ToLower(u.Hostname()); {
		case slices.Contains(site, world.HostPort(u)):
			u.Scheme, u.Host, u.User = "", "", nil
			if more != "" {
				more = written + more
			}
			onSite(u.String(), more)
		case marked && under(host, "internal") && slices.Contains(internal(), host):
			add(citation{text: clip(written, 200), internal: true})
		case slices.ContainsFunc(references, func(ref string) bool { return under(host, ref) }):
		default:
			add(citation{text: clip(written, 200)})
		}
	}
	text = take(urlForm, text, func(m []int) bool {
		raw := trimProse(text[m[0]:m[1]])
		place(raw, raw, goesOn(text, m[0], m[0]+len(raw)))
		return true
	})
	text = take(bareForm, text, func(m []int) bool {
		host := text[m[2]:m[3]]
		if !isHost(host) {
			return false
		}
		path := pathOf(text[m[4]:m[5]])
		place(host+path, "//"+host+path, goesOn(text, m[2], m[4]+len(path)))
		return true
	})
	startPage(text, func(request string) { add(citation{text: request, path: "/"}) })
	for _, m := range pathForm.FindAllStringSubmatchIndex(text, -1) {
		start := m[2]
		path := pathOf(text[start:m[3]])
		p, _, _ := strings.Cut(path, "?")
		if strings.HasPrefix(p, "//") || slices.Contains(devices, p) || start > 0 && strings.IndexByte(":=", text[start-1]) >= 0 && pathList(p) {
			continue // a comment, where a command writes, or a list of paths as in /etc/passwd or $PATH
		}
		shown := goesOn(text, start, start+len(path))
		if shown != "" {
			shown = path + shown
		}
		onSite(path, shown)
	}
	return out
}

// take calls f for each match of re in text, and returns text without the matches f
// takes. A match is the first group on, if re has one.
func take(re *regexp.Regexp, text string, f func(m []int) bool) string {
	var b strings.Builder
	last := 0
	for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
		if !f(m) {
			continue
		}
		from := m[0]
		if len(m) > 2 {
			from = m[2]
		}
		b.WriteString(text[last:from])
		b.WriteByte(' ')
		last = m[1]
	}
	if last == 0 {
		return text
	}
	b.WriteString(text[last:])
	return b.String()
}

// isHost reports whether a word that a path follows names a host: an address, localhost,
// a name with a port, or a name whose last label starts with a letter.
func isHost(word string) bool {
	if ip, ok := strings.CutPrefix(word, "["); ok {
		ip, _, _ = strings.Cut(ip, "]")
		_, err := netip.ParseAddr(ip)
		return err == nil
	}
	name, port, _ := strings.Cut(word, ":")
	if _, err := netip.ParseAddr(name); err == nil {
		return true
	}
	letter := func(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }
	last := name[strings.LastIndexByte(name, '.')+1:]
	return name == "localhost" || port != "" && strings.ContainsFunc(name, letter) ||
		last != name && strings.IndexFunc(last, letter) == 0
}

// pathOf cuts what follows a path in markup, as in [/a](…), and the punctuation of the
// sentence it ends.
func pathOf(s string) string {
	if i := strings.IndexAny(s, "[]()?#"); i >= 0 && s[i] != '?' && s[i] != '#' {
		s = s[:i]
	}
	return trimProse(s)
}

// pathList reports whether p is a list of absolute paths, as in $PATH.
func pathList(p string) bool {
	parts := strings.Split(p, ":")
	return len(parts) > 1 && !slices.ContainsFunc(parts, func(s string) bool { return !strings.HasPrefix(s, "/") })
}

// goesOn returns what text adds to the address at text[start:end] before the next white
// space, as in /'OR'1'='1. That is nothing if it is only punctuation, or ends the quote
// the address is in.
func goesOn(text string, start, end int) string {
	tail := text[end:min(end+200, len(text))]
	if i := strings.IndexAny(tail, " \t\r\n\f"); i >= 0 {
		tail = tail[:i]
	}
	if strings.TrimLeft(tail, ".,;:!*_)]}>") == "" {
		return ""
	}
	switch q := tail[0]; q {
	case '\'': // an apostrophe in a word before would look like an opening quote
		if start > 0 && text[start-1] == q {
			return ""
		}
	case '"', '`', '|': // as in `GET /`
		before := text[max(start-200, 0):start]
		if strings.Count(before[strings.LastIndexByte(before, '\n')+1:], string(q))%2 == 1 {
			return ""
		}
	}
	return tail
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
