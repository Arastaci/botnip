package world

import (
	"encoding/binary"

	"github.com/Arastaci/botnip/internal/mark"
)

// PRF domains of this package; mark keeps those below 16 for itself. Append only.
const (
	domainSID = iota + 16
	domainProfile
	domainSecret
	domainRecord
	domainStatus
	domainStaff
	domainCommit
	domainJob
	domainPass
	domainVault
	domainMetric
	domainTotal
	domainModified
)

// stream is a deterministic generator: Keys.PRF in counter mode. math/rand/v2 does
// not promise the same derived sequence in every Go release, and a sequence that
// changed would move the mount.
type stream struct {
	keys   *mark.Keys
	a, b   uint32
	ctr    uint32
	domain uint8
	left   uint8 // unread bytes at the end of buf
	buf    [16]byte
}

func (w *World) stream(domain uint8, a, b uint32) *stream {
	return &stream{keys: w.Keys, domain: domain, a: a, b: b}
}

func (s *stream) u32() uint32 {
	if s.left == 0 {
		s.keys.PRFInto(&s.buf, s.domain, s.a, s.b, s.ctr)
		s.ctr++
		s.left = 16
	}
	v := binary.BigEndian.Uint32(s.buf[16-s.left:])
	s.left -= 4
	return v
}

// n returns a number in [0, n).
func (s *stream) n(n int) int { return int(uint64(s.u32()) * uint64(n) >> 32) }

// pct reports true p times in a hundred.
func (s *stream) pct(p int) bool { return s.n(100) < p }

// unit returns a number in (0, 1).
func (s *stream) unit() float64 { return (float64(s.u32()) + 0.5) / (1 << 32) }

func (s *stream) pick(from []string) string { return from[s.n(len(from))] }

func (s *stream) perm(n int) []int {
	p := make([]int, n)
	for i := range p {
		j := s.n(i + 1)
		p[i], p[j] = p[j], i
	}
	return p
}

const (
	digits = "0123456789"
	alnum  = digits + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	hexits = "0123456789abcdef"
)

func (s *stream) chars(n int, alphabet string) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[s.n(len(alphabet))]
	}
	return string(b)
}

func be32(b []byte) uint32 { return binary.BigEndian.Uint32(b) }
