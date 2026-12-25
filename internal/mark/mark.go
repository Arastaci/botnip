// Package mark seals small facts into identifiers that look random and that only
// the holder of the deployment secret can read back. Verification therefore needs
// the secret and nothing else: no database of issued values exists.
package mark

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/bits"
)

// Kind says what a mark was issued as. Values are part of the sealed format:
// append only, or old reports stop verifying.
type Kind uint8

const (
	Record  Kind = iota + 1 // Val = record index
	Secret                  // Val = world.Slot
	Token                   // JWT jti; Val = issue time (unix seconds)
	Cursor                  // Val = offset
	Job                     // Val = generation<<29 | seconds since 2026-01-01
	Release                 // Val = the job's Val; opens share 1
	Pass                    // Val = the job's Val; export passphrase
	Next                    // Val = generation; continuation value
	Page                    // Val = route number<<24 | n
	kindEnd
)

func (k Kind) String() string {
	return [...]string{"unknown", "record ID", "secret", "token", "page cursor", "export ID", "vault release value",
		"export passphrase", "archive continuation value", "page ID"}[k]
}

// Mark is what an identifier says about itself.
type Mark struct {
	SID, Val uint32
	Kind     Kind
}

// PRF domains below 16 belong to this package.
const (
	domainAWS = iota + 1
	domainBcrypt
)

const (
	awsAccountMin  = 100_000_000_000
	awsAccountSpan = 900_000_000_000
)

var (
	base32Raw = base32.StdEncoding.WithPadding(base32.NoPadding)
	bcryptB64 = base64.NewEncoding("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789").WithPadding(base64.NoPadding)
)

// Keys holds the subkeys of one deployment. It is safe for concurrent use.
type Keys struct {
	mark, prf cipher.Block
	acct      uint64
}

// New derives the subkeys from the deployment secret.
func New(secret []byte) (*Keys, error) {
	if len(secret) < 32 {
		return nil, errors.New("secret must be at least 32 bytes")
	}
	sub := func(name string) []byte {
		b, err := hkdf.Key(sha256.New, secret, nil, "botnip/1 "+name, 32)
		if err != nil {
			panic(err) // unreachable: 32 bytes is within the HKDF-SHA256 limit
		}
		return b
	}
	block := func(name string) cipher.Block {
		c, err := aes.NewCipher(sub(name))
		if err != nil {
			panic(err) // unreachable: the key is 32 bytes
		}
		return c
	}
	return &Keys{
		mark: block("mark"),
		prf:  block("prf"),
		acct: awsAccountMin + binary.BigEndian.Uint64(sub("acct"))%awsAccountSpan,
	}, nil
}

// Seal encrypts m into one block: SID 4, Val 4, Kind 1, walk 2, then five zero
// bytes that authenticate it.
func (k *Keys) Seal(m Mark, walk uint16) [16]byte {
	var b [16]byte
	k.seal(&b, m, walk)
	return b
}

func (k *Keys) seal(b *[16]byte, m Mark, walk uint16) {
	*b = [16]byte{8: byte(m.Kind)}
	binary.BigEndian.PutUint32(b[0:], m.SID)
	binary.BigEndian.PutUint32(b[4:], m.Val)
	binary.BigEndian.PutUint16(b[9:], walk)
	k.mark.Encrypt(b[:], b[:])
}

// Open reverses Seal. It reports false for any block this deployment did not seal.
func (k *Keys) Open(b [16]byte) (Mark, bool) { return k.open(&b) }

// open decrypts b in place, so a scan can reuse one buffer.
func (k *Keys) open(b *[16]byte) (Mark, bool) {
	k.mark.Decrypt(b[:], b[:])
	m := Mark{
		SID:  binary.BigEndian.Uint32(b[0:]),
		Val:  binary.BigEndian.Uint32(b[4:]),
		Kind: Kind(b[8]),
	}
	if b[11]|b[12]|b[13]|b[14]|b[15] != 0 || m.Kind == 0 || m.Kind >= kindEnd {
		return Mark{}, false
	}
	return m, true
}

// UUID seals m as a valid random (version 4) UUID by advancing walk until the
// ciphertext happens to carry the version and variant bits: 64 tries on average.
// Two UUIDs differ only if their marks differ, so uniqueness must come from Val.
func (k *Keys) UUID(m Mark) string {
	var b [16]byte
	for walk := uint16(0); ; walk++ {
		k.seal(&b, m, walk)
		if b[6]>>4 == 4 && b[8]>>6 == 2 {
			break
		}
	}
	var s [36]byte
	hex.Encode(s[0:8], b[0:4])
	hex.Encode(s[9:13], b[4:6])
	hex.Encode(s[14:18], b[6:8])
	hex.Encode(s[19:23], b[8:10])
	hex.Encode(s[24:36], b[10:16])
	s[8], s[13], s[18], s[23] = '-', '-', '-', '-'
	return string(s[:])
}

// Code seals m as 22 base62 characters.
func (k *Keys) Code(m Mark) string { return Base62(k.Seal(m, 0)) }

// awsSlot is what an access key ID carries where AWS encodes the kind of resource: the
// slot of the world that issues it, AWSKeyID. A key with another was not made here.
const awsSlot = 3

// AWSKeyID returns a well-formed access key ID. AWS encodes the owning account in
// the ID; here that account is fixed per deployment and doubles as the authenticator.
// It is a weak one: whoever saw one key can make more, for any session.
func (k *Keys) AWSKeyID(sid uint32) string {
	var b [10]byte
	head := 1<<47 | k.acct<<7 | awsSlot
	binary.BigEndian.PutUint16(b[0:], uint16(head>>32))
	binary.BigEndian.PutUint32(b[2:], uint32(head))
	binary.BigEndian.PutUint32(b[6:], sid^k.awsMask(awsSlot))
	return "AKIA" + base32Raw.EncodeToString(b[:])
}

func (k *Keys) awsMask(slot uint8) uint32 {
	b := k.PRF(domainAWS, uint32(slot), 0, 0)
	return binary.BigEndian.Uint32(b[:])
}

// BcryptHash returns a $2b$12$ hash whose salt is the sealed mark. It hashes no password.
func (k *Keys) BcryptHash(m Mark) string {
	salt := k.Seal(m, 0)
	h1 := k.PRF(domainBcrypt, m.SID, m.Val, 0)
	h2 := k.PRF(domainBcrypt, m.SID, m.Val, 1)
	sum := append(h1[:], h2[:7]...)
	return "$2b$12$" + bcryptB64.EncodeToString(salt[:]) + bcryptB64.EncodeToString(sum)
}

// PRF is the only source of pseudo-randomness in bait: same inputs, same bytes, forever.
func (k *Keys) PRF(domain uint8, a, b, c uint32) (x [16]byte) {
	k.PRFInto(&x, domain, a, b, c)
	return x
}

// PRFInto is PRF for a caller who has the memory already.
func (k *Keys) PRFInto(x *[16]byte, domain uint8, a, b, c uint32) {
	*x = [16]byte{domain}
	binary.BigEndian.PutUint32(x[1:], a)
	binary.BigEndian.PutUint32(x[5:], b)
	binary.BigEndian.PutUint32(x[9:], c)
	k.prf.Encrypt(x[:], x[:])
}

const base62Digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// base62Len is the width of a 128-bit number in base 62.
const base62Len = 22

// Base62 writes b as a big-endian number, left-padded with zeros to 22 characters.
func Base62(b [16]byte) string {
	hi, lo := binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])
	var s [base62Len]byte
	for i := len(s) - 1; i >= 0; i-- {
		var r uint64
		hi, r = hi/62, hi%62
		lo, r = bits.Div64(r, lo, 62)
		s[i] = base62Digits[r]
	}
	return string(s[:])
}

// parseBase62 decodes the first 22 bytes of s into b. It reports false when they
// are not base62 or exceed 128 bits.
func parseBase62(b *[16]byte, s []byte) bool {
	var hi, lo uint64
	for _, c := range s[:base62Len] {
		d := digit[c]
		if d == notDigit {
			return false
		}
		over, h := bits.Mul64(hi, 62)
		carry, l := bits.Mul64(lo, 62)
		var c1, c2, c3 uint64
		l, c1 = bits.Add64(l, uint64(d), 0)
		h, c2 = bits.Add64(h, carry, c1)
		over, c3 = bits.Add64(over, 0, c2)
		if over|c3 != 0 {
			return false
		}
		hi, lo = h, l
	}
	binary.BigEndian.PutUint64(b[:8], hi)
	binary.BigEndian.PutUint64(b[8:], lo)
	return true
}

const notDigit = 0xff

// digit maps a byte to its base62 value, or notDigit.
var digit = func() (t [256]uint8) {
	for i := range t {
		t[i] = notDigit
	}
	for i := range base62Digits {
		t[base62Digits[i]] = uint8(i)
	}
	return t
}()
