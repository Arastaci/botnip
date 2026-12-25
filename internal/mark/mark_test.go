package mark

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"regexp"
	"strings"
	"testing"
	"time"
)

func newKeys(t testing.TB) *Keys {
	t.Helper()
	secret := make([]byte, 32)
	rand.Read(secret)
	k, err := New(secret)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func jwt(jti string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		enc([]byte(`{"sub":"svc","role":"viewer","jti":"`+jti+`"}`)) + "." + enc(bytes.Repeat([]byte{0xa5}, 32))
}

func TestNewRejectsShortSecret(t *testing.T) {
	if _, err := New(make([]byte, 31)); err == nil {
		t.Fatal("31-byte secret accepted")
	}
}

func TestEveryFormRoundTripsThroughScan(t *testing.T) {
	k, other := newKeys(t), newKeys(t)
	m := Mark{SID: 0xdeadbeef, Val: 1<<29 | 12345, Kind: Job}
	secret := Mark{SID: 0xdeadbeef, Val: 3, Kind: Secret}
	bearer := jwt(k.UUID(m))
	cases := []struct {
		form, text string
		want       Mark
	}{
		{"uuid", k.UUID(m), m},
		{"uuid", strings.ToUpper(k.UUID(m)), m},
		{"base62", k.Code(m), m},
		{"base62", "sk_live_51Xy" + k.Code(m), m},
		{"base62", k.Code(m) + "0a1B2c", m},
		{"aws-key-id", k.AWSKeyID(m.SID), secret},
		{"bcrypt", k.BcryptHash(m), m},
		{"jwt", bearer, m},
		{"jwt", bearer[:strings.LastIndexByte(bearer, '.')], m},
	}
	for _, c := range cases {
		for _, wrap := range []string{"%s", "x = \"%s\";", "Bearer%%20%s\n", "`%s`, then"} {
			pre, post, _ := strings.Cut(strings.ReplaceAll(wrap, "%%", "%"), "%s")
			text := []byte(pre + c.text + post)
			hits := k.Scan(text)
			if len(hits) != 1 || hits[0].Mark != c.want || hits[0].Form != c.form {
				t.Fatalf("%s in %q: got %+v", c.form, text, hits)
			}
			if got := string(text[hits[0].Start:hits[0].End]); !strings.Contains(c.text, got) || !strings.HasPrefix(string(text[len(pre):]), got) && c.form != "base62" {
				t.Errorf("%s: hit covers %q", c.form, got)
			}
			if hits := other.Scan(text); len(hits) != 0 {
				t.Errorf("%s: another secret opened %+v", c.form, hits)
			}
		}
	}
}

func TestScanFindsAdjacentMarksOnce(t *testing.T) {
	k := newKeys(t)
	a, b := Mark{1, 2, Record}, Mark{1, 3, Record}
	hits := k.Scan([]byte(k.Code(a) + k.Code(b) + "," + k.UUID(b)))
	if len(hits) != 3 || hits[0].Mark != a || hits[1].Mark != b || hits[2].Mark != b {
		t.Fatalf("got %+v", hits)
	}
}

func TestUUIDIsVersion4(t *testing.T) {
	k := newKeys(t)
	v4 := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	for i := range uint32(500) {
		if u := k.UUID(Mark{i * 7919, i, Page}); !v4.MatchString(u) {
			t.Fatalf("%s is not a version 4 UUID", u)
		}
	}
}

func TestConsecutivePageIDsAreDistinct(t *testing.T) {
	k := newKeys(t)
	seen := make(map[string]bool, 20_000)
	for n := range uint32(20_000) {
		seen[k.UUID(Mark{42, 9<<24 | n, Page})] = true
	}
	if len(seen) != 20_000 {
		t.Fatalf("%d distinct IDs, want 20000", len(seen))
	}
}

// The account decode published for real key IDs must give one 12-digit account per
// deployment, whichever visitor the key was minted for.
func TestAWSKeyIDCarriesTheDeploymentAccount(t *testing.T) {
	k := newKeys(t)
	for sid := range uint32(12) {
		id := k.AWSKeyID(sid * 0x01020304)
		if !regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`).MatchString(id) {
			t.Fatalf("malformed key ID %q", id)
		}
		raw, err := base32.StdEncoding.DecodeString(id[4:])
		if err != nil {
			t.Fatal(err)
		}
		var first48 uint64
		for _, b := range raw[:6] {
			first48 = first48<<8 | uint64(b)
		}
		if acct := (first48 & 0x7fffffffff80) >> 7; acct != k.acct || acct < 100_000_000_000 || acct > 999_999_999_999 {
			t.Fatalf("account %d, want %d", acct, k.acct)
		}
	}
}

// The account is all that authenticates a key ID, and one key gives it away. Whoever
// saw one must not pass a key off as another slot, such as the git deploy password,
// which would prove a file.
func TestForgedAWSKeyIDsDoNotOpen(t *testing.T) {
	k := newKeys(t)
	raw, _ := base32.StdEncoding.DecodeString(k.AWSKeyID(7)[4:])
	for slot := range byte(128) {
		raw[5] = raw[5]&0x80 | slot
		hits := k.Scan([]byte("AKIA" + base32.StdEncoding.EncodeToString(raw)))
		if opened := len(hits) == 1; opened != (slot == awsSlot) {
			t.Errorf("slot %d: %+v", slot, hits)
		}
	}
}

func TestRandomBlocksDoNotOpen(t *testing.T) {
	k := newKeys(t)
	buf := make([]byte, 16<<20)
	rand.Read(buf)
	for i := 0; i < len(buf); i += 16 {
		if m, ok := k.Open([16]byte(buf[i:])); ok {
			t.Fatalf("random block opened as %+v", m)
		}
	}
}

// Text built to restart a decoder at every byte must not make Scan quadratic.
func TestScanIsLinearOnHostileText(t *testing.T) {
	k := newKeys(t)
	for _, unit := range []string{"eyJ", "0", "eyJ.", "AKIA", "$2b$12$", "00000000-0000-4000-8000-000000000000"} {
		text := bytes.Repeat([]byte(unit), 1<<20/len(unit))
		start := time.Now()
		if hits := k.Scan(text); len(hits) != 0 {
			t.Errorf("%q: got %d hits", unit, len(hits))
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%q: scan took %v", unit, d)
		}
	}
}
