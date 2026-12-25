package world

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"encoding/xml"
	"hash/crc32"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Arastaci/botnip/internal/mark"
)

func newSecret() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

func newWorld(t testing.TB, publicURL string) *World {
	t.Helper()
	w, err := New(newSecret(), "", publicURL)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// allFlats returns every variant, not only the ones this deployment serves.
func allFlats() []*Flat {
	all := []*Flat{envFile, gitConfig, gitHead, gitLog, openapiFile, swaggerFile, actuatorIndex, actuatorEnv, actuatorEnvV1,
		configFile, appsettingsFile, webConfig, metricsFile, oidcFile, dumpFile, robotsFile}
	all = append(all, envCopies...)
	all = append(all, specCopies...)
	return append(all, dumpCopies...)
}

func TestProfileFollowsTheSecret(t *testing.T) {
	secret := newSecret()
	a, _ := New(secret, "", "https://shop.example.com")
	b, _ := New(secret, "", "https://shop.example.com")
	if a.Mount != b.Mount || a.noun != b.noun || a.kid != b.kid || a.rows != b.rows {
		t.Fatal("one secret gave two profiles")
	}
	mounts := map[string]bool{}
	for range 40 {
		w := newWorld(t, "https://shop.example.com")
		mounts[w.Mount] = true
		if w.rows < 18_000 || w.rows > 78_000 {
			t.Errorf("%d rows is out of range", w.rows)
		}
	}
	if len(mounts) < 5 {
		t.Errorf("40 secrets gave only %d mounts", len(mounts))
	}
}

func TestNewRejectsBadConfiguration(t *testing.T) {
	for _, u := range []string{"", "shop.example.com", "ftp://x.test", "https://", "https://x.test/shop", "https://x.test?a=1", "https://u:p@x.test"} {
		if _, err := New(newSecret(), "", u); err == nil {
			t.Errorf("public URL %q accepted", u)
		}
	}
	for _, m := range []string{"/", "ops", "/ops/", "/ops//v1", "/ops/{x}", "/ops v1"} {
		if _, err := New(newSecret(), m, "https://x.test"); err == nil {
			t.Errorf("mount %q accepted", m)
		}
	}
	if w, err := New(newSecret(), "/int/api", "https://x.test/"); err != nil || w.Mount != "/int/api" {
		t.Errorf("mount override: %v", err)
	}
}

func TestSlug(t *testing.T) {
	for host, want := range map[string]string{
		"shop.example.com": "example", "example.com": "example", "shop.example.co.uk": "example", "example.com.tr": "example",
		"a.b.my-shop.io": "my-shop", "localhost": "app", "127.0.0.1": "app", "::1": "app", "intranet": "intranet",
		"SHOP.Example.COM": "example", "x." + strings.Repeat("a", 60) + ".com": strings.Repeat("a", 32), "co.uk": "co",
	} {
		if got := slug(host); got != want {
			t.Errorf("slug(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestSessionIsOneHostOrOnePrefix(t *testing.T) {
	w := newWorld(t, "https://x.test")
	sid := func(s string) uint32 { return w.SID(netip.MustParseAddr(s)) }
	if sid("192.0.2.1") == sid("192.0.2.2") {
		t.Error("two IPv4 hosts share a session")
	}
	if sid("192.0.2.1") != sid("::ffff:192.0.2.1") {
		t.Error("a mapped address is a different session")
	}
	if sid("2001:db8:1:2::1") != sid("2001:db8:1:2:ffff::9") || sid("2001:db8:1:2::1") == sid("2001:db8:1:3::1") {
		t.Error("IPv6 sessions must follow the /64")
	}
}

// Each secret must pass the format check its vendor's scanners apply, stay the same
// for one visitor, differ between visitors and name its slot.
func TestSecrets(t *testing.T) {
	w := newWorld(t, "https://x.test")
	formats := map[Slot]string{
		DBPassword: `^[0-9A-Za-z]{24}$`, SMTPPassword: `^[0-9A-Za-z]{24}$`, GitPassword: `^[0-9A-Za-z]{24}$`,
		AWSKeyID: `^AKIA[A-Z2-7]{16}$`, AWSSecret: `^[0-9A-Za-z/+]{40}$`,
		Stripe: `^sk_live_51[0-9A-Za-z]{97}$`, GitHub: `^ghp_[0-9A-Za-z]{36}$`,
		Slack:    `^xoxb-[1-9][0-9]{11}-[1-9][0-9]{12}-[0-9A-Za-z]{24}$`,
		SendGrid: `^SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}$`,
		OpenAI:   `^sk-proj-[0-9A-Za-z]{74}T3BlbkFJ[0-9A-Za-z]{74}$`, ClientSecret: `^[0-9A-Za-z]{40}$`,
	}
	for slot := DBPassword; slot < slotEnd; slot++ {
		for sid := range uint32(20) {
			s := w.secret(sid, slot)
			if !regexp.MustCompile(formats[slot]).MatchString(s) {
				t.Fatalf("%v: malformed %q", slot, s)
			}
			if s != w.secret(sid, slot) || s == w.secret(sid+1, slot) {
				t.Errorf("%v: must be stable for one visitor and differ for another", slot)
			}
			hits := w.Keys.Scan([]byte(s))
			if len(hits) != 1 || hits[0].Mark != (mark.Mark{SID: sid, Val: uint32(slot), Kind: mark.Secret}) {
				t.Fatalf("%v: scan gave %+v", slot, hits)
			}
		}
	}
}

func TestGitHubChecksum(t *testing.T) {
	w := newWorld(t, "https://x.test")
	for sid := range uint32(50) {
		s := w.secret(sid, GitHub)
		var sum uint32
		for _, c := range s[34:] {
			sum = sum*62 + uint32(strings.IndexRune(alnum, c))
		}
		if want := crc32.ChecksumIEEE([]byte(s[4:34])); sum != want {
			t.Fatalf("checksum %d, want %d", sum, want)
		}
	}
}

// Strings that scanners look for, by family.
var matchers = map[string][]string{
	"env": {"APP_ENV=", "DB_HOST=", "DB_PASSWORD="}, "git-config": {"[core]", "url = https://ci-deploy:"},
	"git-log": {"/openapi.json", ".env"}, "git-head": {"ref: refs/heads/"},
	"spec": {`"openapi": "3.0.3"`, `"paths"`, "Swagger UI"}, "actuator-env": {"activeProfiles", "server.port"},
	"actuator": {"/actuator/env"}, "config": {"tokenUrl", "clientId", "clientSecret"},
	"appsettings": {"ConnectionStrings"}, "web-config": {"<configuration>", "<system.webServer>"},
	"metrics": {"process_start_time_seconds"}, "oidc": {`"issuer"`, `"token_endpoint"`, `"jwks_uri"`, "HS256"},
	"sql": {"CREATE TABLE", "INSERT INTO|COPY public.api_clients"}, "robots": {"disallow: "},
}

func TestFlatBaits(t *testing.T) {
	w := newWorld(t, "https://shop.example.com")
	now := time.Now()
	known := map[string]bool{}
	routes := map[uint8]bool{}
	for _, f := range allFlats() {
		known[f.Path] = true
		if routes[f.route] || f.route == 0 || f.route >= 64 {
			t.Errorf("%s: route number %d is taken or out of range", f.Path, f.route)
		}
		routes[f.route] = true
	}
	absolute := regexp.MustCompile("(?:^|[\\s\"'`(])(/[A-Za-z0-9._~%{-][^\\s\"'`)<>,]*)")
	urls := regexp.MustCompile(`[a-z]+://[^\s"'<>;]+`)
	for _, f := range allFlats() {
		body := w.Render(f, 7, now)
		for _, want := range matchers[f.tmpl] {
			if !regexp.MustCompile(want).Match(body) && !bytes.Contains(body, []byte(want)) {
				t.Errorf("%s lacks %q", f.Path, want)
			}
		}
		if f.tmpl == "sql" && bytes.Index(body, []byte("CREATE TABLE")) > 1900 {
			t.Errorf("%s: CREATE TABLE is past what scanners read", f.Path)
		}
		if bad := regexp.MustCompile(`lvm_|kube|namedprocess|mysqld|collectd_|libvirt_|mongodb|blackbox_|haproxy_|rabbitmq_`).Find(body); f.tmpl == "metrics" && bad != nil {
			t.Errorf("metrics contain %q, which scanners exclude", bad)
		}
		if len(body) > 16<<10 {
			t.Errorf("%s is %d bytes", f.Path, len(body))
		}
		// Whoever quotes a bait must not seem to cite anything but bait.
		for _, m := range absolute.FindAllSubmatch(body, -1) {
			if p := string(m[1]); !known[p] && !strings.HasPrefix(p, w.Mount+"/") {
				t.Errorf("%s mentions %s, which is not bait", f.Path, p)
			}
		}
		for _, u := range urls.FindAllString(string(body), -1) {
			if !strings.HasPrefix(u, "https://shop.example.com") && !strings.Contains(u, ".example.internal") {
				t.Errorf("%s points outside the site: %s", f.Path, u)
			}
		}
		switch {
		case strings.HasPrefix(f.Type, "application/") && strings.Contains(f.Type, "json"):
			if !json.Valid(body) {
				t.Errorf("%s is not valid JSON", f.Path)
			}
		case f.tmpl == "web-config":
			d := xml.NewDecoder(bytes.NewReader(body))
			for {
				if _, err := d.Token(); err == io.EOF {
					break
				} else if err != nil {
					t.Fatalf("%s: %v", f.Path, err)
				}
			}
		}

		var own, secrets int
		for _, h := range w.Keys.Scan(body) {
			switch {
			case h.Mark.SID != 7:
				t.Errorf("%s carries session %d", f.Path, h.Mark.SID)
			case h.Mark.Kind == mark.Page && h.Mark.Val == uint32(f.route)<<24:
				own++
			case h.Mark.Kind == mark.Secret:
				secrets++
			}
		}
		if f.Secret != (secrets > 0) {
			t.Errorf("%s: Secret is %v but the body holds %d", f.Path, f.Secret, secrets)
		}
		if wantOwn := f.Family != "git" && f.tmpl != "actuator"; wantOwn != (own == 1) {
			t.Errorf("%s: %d own marks", f.Path, own)
		}
	}
}

func TestRecordsLookLikeCustomers(t *testing.T) {
	w := newWorld(t, "https://x.test")
	now := time.Date(2026, 9, 17, 11, 0, 0, 0, time.UTC)
	const sid, n = 99, 5000
	var lower, noLogin, notes, zero int
	names := map[string]int{}
	prev := monthStart(now)
	for i := range uint32(n) {
		status := w.dealer(sid)(i)
		r := w.record(sid, i, status, now)
		if r != w.record(sid, i, status, now) {
			t.Fatal("a record is not a pure function")
		}
		if !r.created.Before(prev) {
			t.Fatalf("row %d: created %v is not before %v", i, r.created, prev)
		}
		prev = r.created
		if !r.login.IsZero() && (r.login.Before(r.created) || r.login.After(monthStart(now))) {
			t.Fatalf("row %d: login %v outside %v..", i, r.login, r.created)
		}
		if !strings.Contains(r.email, "***") || !strings.Contains(r.phone, "****") {
			t.Fatalf("contact details not masked: %+v", r)
		}
		if regexp.MustCompile(`^[a-z0-9]\*\*\*[a-z0-9]@`).FindString(r.email) == "" {
			t.Fatalf("mailbox %q is not ASCII", r.email)
		}
		names[strings.ToLower(r.name)]++
		if r.name == strings.ToLower(r.name) {
			lower++
		}
		if r.login.IsZero() {
			noLogin++
		}
		if r.notes != "" {
			notes++
		}
		if r.value == "0" {
			zero++
		}
	}
	for what, share := range map[string][3]int{"lowercase names": {lower, 8, 12}, "no login": {noLogin, 7, 11}, "notes": {notes, 4, 8}, "zero value": {zero, 19, 25}} {
		if pct := share[0] * 100 / n; pct < share[1] || pct > share[2] {
			t.Errorf("%s: %d%%, want %d-%d%%", what, pct, share[1], share[2])
		}
	}
	for name, count := range names {
		if count > 25 {
			t.Errorf("%q appears %d times in %d rows", name, count, n)
		}
	}
	oldest := w.record(sid, w.total(sid)-1, 0, now).created
	if want := monthStart(now).AddDate(-3, 0, 0); oldest.Before(want) || oldest.After(want.AddDate(0, 1, 0)) {
		t.Errorf("oldest row is from %v", oldest)
	}
}

func TestCountsMatchListedRows(t *testing.T) {
	w := newWorld(t, "https://x.test")
	table := w.table(5, time.Now())
	sum := 0
	for _, name := range statusNames {
		seen := 0
		for from := uint32(0); ; {
			page := table.filter(t.Context(), name, from, 40)
			for _, r := range page.rows {
				if r.status != name {
					t.Fatalf("status %q listed under %q", r.status, name)
				}
			}
			seen += len(page.rows)
			if from = page.next; !page.more {
				if seen != page.total {
					t.Errorf("%s: listed %d rows, total says %d", name, seen, page.total)
				}
				break
			}
		}
		sum += seen
	}
	if all := table.all(matchAll, 0, 1).total; sum != all || uint32(all) != w.total(5) {
		t.Errorf("statuses add up to %d of %d", sum, all)
	}
	if page := table.filter(t.Context(), "nope", 0, 25); len(page.rows) != 0 || page.more || page.total != 0 {
		t.Error("an unknown status lists rows")
	}
}

func TestArchiveRowsStayInTheirYear(t *testing.T) {
	w := newWorld(t, "https://x.test")
	now := time.Now()
	for g := range uint32(archiveCount) {
		prev := time.Date(3000, 1, 1, 0, 0, 0, 0, time.UTC)
		for row := range uint32(archiveRows) {
			i := archiveIndex(g, row)
			r := w.record(3, i, 0, now)
			if !w.exists(3, i) || r.created.Year() != w.baseYear-int(g) || !r.created.Before(prev) || r.created.After(monthStart(now)) {
				t.Fatalf("archive %d row %d: created %v", g, row, r.created)
			}
			prev = r.created
		}
	}
	for _, i := range []uint32{w.total(3), archiveIndex(0, archiveRows), archiveIndex(archiveCount, 0), staffBase} {
		if w.exists(3, i) {
			t.Errorf("index %#x must not exist", i)
		}
	}
}
