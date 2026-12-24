package mark

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
)

// Hit is one mark found in a text, at text[Start:End].
type Hit struct {
	Start, End int
	Form       string // uuid | base62 | aws-key-id | bcrypt | jwt
	Mark       Mark
}

// maxScan bounds the work one report can cause.
const maxScan = 8 << 20

// Scan finds every mark of this deployment in text, in order and without overlap.
// It runs in time linear in len(text), whatever the text contains.
func (k *Keys) Scan(text []byte) []Hit {
	s := scanner{k: k, text: text[:min(len(text), maxScan)]}
	return s.run(false)
}

type scanner struct {
	k    *Keys
	text []byte
	buf  [16]byte
}

func (s *scanner) run(nested bool) []Hit {
	var hits []Hit
	jwtTried := 0 // end of the last header-like run already tried: every eyJ in it shares one payload
	for i := 0; i < len(s.text); {
		h := Hit{Start: i}
		var ok bool
		switch c := s.text[i]; {
		case c == '$':
			h.Form = "bcrypt"
			h.Mark, h.End, ok = s.bcrypt(i)
		case c == 'A':
			h.Form = "aws-key-id"
			h.Mark, h.End, ok = s.aws(i)
		case c == 'e' && !nested && i >= jwtTried && bytes.HasPrefix(s.text[i:], []byte("eyJ")):
			h.Form = "jwt"
			h.Mark, h.End, ok = s.jwt(i, &jwtTried)
		}
		if !ok && isHex(s.text[i]) {
			h.Form = "uuid"
			h.Mark, h.End, ok = s.uuid(i)
		}
		// 2^128 / 62^21 is below 8, so a sealed block always starts with 0-7.
		if c := s.text[i]; !ok && c >= '0' && c <= '7' {
			h.Form = "base62"
			h.Mark, h.End, ok = s.base62(i)
		}
		if ok {
			hits = append(hits, h)
			i = h.End
			continue
		}
		i++
	}
	return hits
}

func (s *scanner) base62(i int) (Mark, int, bool) {
	end := i + base62Len
	if end > len(s.text) || !parseBase62(&s.buf, s.text[i:end]) {
		return Mark{}, 0, false
	}
	m, ok := s.k.open(&s.buf)
	return m, end, ok
}

func (s *scanner) uuid(i int) (Mark, int, bool) {
	end := i + 36
	if end > len(s.text) || s.text[i+8] != '-' {
		return Mark{}, 0, false
	}
	t := s.text[i:end]
	if t[13] != '-' || t[18] != '-' || t[23] != '-' {
		return Mark{}, 0, false
	}
	n := 0
	for _, part := range [...][2]int{{0, 8}, {9, 13}, {14, 18}, {19, 23}, {24, 36}} {
		w, err := hex.Decode(s.buf[n:], t[part[0]:part[1]])
		if err != nil {
			return Mark{}, 0, false
		}
		n += w
	}
	m, ok := s.k.open(&s.buf)
	return m, end, ok
}

func (s *scanner) aws(i int) (Mark, int, bool) {
	end := i + 20
	if end > len(s.text) {
		return Mark{}, 0, false
	}
	t := s.text[i:end]
	if t[1] != 'K' && t[1] != 'S' || t[2] != 'I' || t[3] != 'A' {
		return Mark{}, 0, false
	}
	var b [10]byte
	if _, err := base32Raw.Decode(b[:], t[4:]); err != nil {
		return Mark{}, 0, false
	}
	head := uint64(binary.BigEndian.Uint16(b[0:]))<<32 | uint64(binary.BigEndian.Uint32(b[2:]))
	if (head&0x7fffffffff80)>>7 != s.k.acct {
		return Mark{}, 0, false
	}
	slot := uint8(head & 0x7f)
	return Mark{
		SID:  binary.BigEndian.Uint32(b[6:]) ^ s.k.awsMask(slot),
		Val:  uint32(slot),
		Kind: Secret,
	}, end, true
}

func (s *scanner) bcrypt(i int) (Mark, int, bool) {
	const prefix, salt, sum = 7, 22, 31 // $2b$12$ + salt + checksum
	end := i + prefix + salt
	if end > len(s.text) {
		return Mark{}, 0, false
	}
	t := s.text[i:end]
	if t[1] != '2' || t[3] != '$' || t[6] != '$' {
		return Mark{}, 0, false
	}
	if _, err := bcryptB64.Decode(s.buf[:], t[prefix:]); err != nil {
		return Mark{}, 0, false
	}
	m, ok := s.k.open(&s.buf)
	for n := 0; ok && n < sum && end < len(s.text) && (digit[s.text[end]] != notDigit || s.text[end] == '.' || s.text[end] == '/'); n++ {
		end++
	}
	return m, end, ok
}

// jwt decodes the payload of the token starting at i. A report often cuts the
// signature, so only the first two segments must be present.
func (s *scanner) jwt(i int, tried *int) (Mark, int, bool) {
	dot := s.segment(i)
	*tried = dot
	if dot >= len(s.text) || s.text[dot] != '.' {
		return Mark{}, 0, false
	}
	end := s.segment(dot + 1)
	payload := make([]byte, base64.RawURLEncoding.DecodedLen(end-dot-1))
	n, _ := base64.RawURLEncoding.Decode(payload, s.text[dot+1:end]) // a cut payload still yields its first bytes
	inner := scanner{k: s.k, text: payload[:n]}
	hits := inner.run(true)
	if len(hits) == 0 {
		return Mark{}, 0, false
	}
	if end < len(s.text) && s.text[end] == '.' {
		end = s.segment(end + 1)
	}
	return hits[0].Mark, end, true
}

// segment returns the end of the base64url run starting at i.
func (s *scanner) segment(i int) int {
	for i < len(s.text) && (digit[s.text[i]] != notDigit || s.text[i] == '-' || s.text[i] == '_') {
		i++
	}
	return i
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}
