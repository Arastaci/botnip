package world

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Arastaci/botnip/internal/mark"
)

var update = flag.Bool("update", false, "rewrite testdata/golden.txt")

// Reports quote what a deployment issued and must verify for good, and the sidecar and
// its nginx snippet must agree on the mount. So everything a secret derives is fixed:
// when this test fails, old reports no longer verify, unless the change only appends.
func TestSealedFormatIsFixed(t *testing.T) {
	w, err := New([]byte("botnip format test, 32 bytes!!!!"), "", "https://shop.example.com")
	if err != nil {
		t.Fatal(err)
	}
	const sid = 0x5eed0001
	now := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }

	line("mount %s, noun %s, roles %s and %s, prefix %s", w.Mount, w.noun, w.low, w.high, w.prefix)
	line("kid %s, signing key %s, version %s, postgres %s, region %s", w.kid, w.jwtKey, w.version, w.postgres, w.region)
	line("rows %d, tiers %v, camel %v, shape %d, codecs %v", w.rows, w.tiers, w.camel, w.shape, w.codecs)
	line("client %s", w.clientID(sid))
	for slot := Slot(1); slot < slotEnd; slot++ {
		line("slot %d, %s: %s", slot, slot, w.secret(sid, slot))
	}
	m := mark.Mark{SID: sid, Val: 0x01020304, Kind: mark.Record}
	line("uuid %s, code %s, bcrypt %s", w.Keys.UUID(m), w.Keys.Code(m), w.Keys.BcryptHash(m))
	line("token %s", w.issueToken(sid, now))
	for _, val := range []uint32{0, 1, staffBase | 7} {
		label, _ := w.Describe(mark.Mark{SID: sid, Val: val, Kind: mark.Record})
		line("record %#x: %s", val, label)
	}
	for k := mark.Token; k <= mark.Next; k++ {
		val := uint32(now.Unix())
		if k != mark.Token {
			val = 2<<29 | 86_400*3
		}
		label, at := w.Describe(mark.Mark{SID: sid, Val: val, Kind: k})
		line("kind %d, %s: %s at %s", k, w.Keys.Code(mark.Mark{SID: sid, Val: val, Kind: k}), label, at.Format(time.RFC3339))
	}
	for num := range uint8(128) {
		path, api := w.RoutePath(num)
		if path == "" {
			continue
		}
		page := mark.Mark{SID: sid, Val: uint32(num)<<24 | 5, Kind: mark.Page}
		label, _ := w.Describe(page)
		line("route %d, %s, api %v: %s, proves %q", num, path, api, label, w.OwnPath(page))
	}
	b.Write(w.Render(envFile, sid, now))

	const golden = "testdata/golden.txt"
	if *update {
		if err := os.WriteFile(golden, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(b.String(), "\n")
	for i, line := range strings.Split(string(want), "\n") {
		if i >= len(got) || got[i] != line {
			t.Fatalf("line %d of %s changed: old reports would no longer verify\n got %.300q\nwant %.300q", i+1, golden, got[min(i, len(got)-1)], line)
		}
	}
	if len(got) > len(strings.Split(string(want), "\n")) {
		t.Errorf("%s gained lines; run go test -run TestSealedFormatIsFixed -update if they only append", golden)
	}
}
