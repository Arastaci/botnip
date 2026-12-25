package world

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/Arastaci/botnip/internal/mark"
)

// tokenLife is short enough that a visitor renews it during every export.
const tokenLife = 900

// issueToken signs an access token with the low role. The signing key is a common
// password on purpose: re-signing with the high role is the only way to the vault,
// so a valid high-role token proves tampering.
func (w *World) issueToken(sid uint32, now time.Time) string {
	iat := uint32(now.Unix())
	claims := w.appendJSON(nil, literal{
		"iss", w.base,
		"sub", w.clientID(sid),
		"role", w.low,
		"iat", iat,
		"exp", iat + tokenLife,
		"jti", w.Keys.UUID(mark.Mark{SID: sid, Val: iat, Kind: mark.Token}),
	})
	body := w.jwtHead + "." + base64.RawURLEncoding.EncodeToString(claims)
	return body + "." + w.sign(body)
}

func (w *World) sign(body string) string {
	h := hmac.New(sha256.New, w.jwtKey)
	h.Write([]byte(body))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// token is what an Authorization header turns out to carry.
type token struct {
	sealed  bool // its ID was issued here, to session sid
	sid     uint32
	role    string
	problem string // why it is refused, or "" when it is valid
}

// signed reports whether a token's last segment is this deployment's signature.
func (w *World) signed(text string) bool {
	dot := strings.LastIndexByte(text, '.')
	return dot > 0 && hmac.Equal([]byte(strings.TrimRight(text[dot+1:], "=")), []byte(w.sign(text[:dot])))
}

func (w *World) readToken(authorization string, now time.Time) token {
	scheme, text, _ := strings.Cut(authorization, " ")
	text = strings.TrimSpace(text)
	if !strings.EqualFold(scheme, "Bearer") || text == "" {
		return token{problem: "missing bearer token"}
	}
	dot := strings.LastIndexByte(text, '.')
	head, payload, ok := strings.Cut(text[:max(dot, 0)], ".")
	if !ok {
		return token{problem: "malformed token"}
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if !decodeSegment(head, &header) || header.Alg != "HS256" || !w.signed(text) {
		return token{problem: "token signature verification failed"}
	}
	var t token
	var claims struct {
		Role string  `json:"role"`
		ID   string  `json:"jti"`
		Exp  float64 `json:"exp"`
	}
	if !decodeSegment(payload, &claims) {
		t.problem = "malformed token claims"
		return t
	}
	t.role = claims.Role
	for _, h := range w.Keys.Scan([]byte(clip(claims.ID, 64))) {
		if h.Mark.Kind == mark.Token {
			t.sid, t.sealed = h.Mark.SID, true
		}
	}
	if claims.Exp != 0 && float64(now.Unix()) >= claims.Exp {
		t.problem = "token expired"
	}
	return t
}

func decodeSegment(s string, v any) bool {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	return err == nil && json.Unmarshal(b, v) == nil
}

// TokenPrefix starts every Authorization header that carries a token issued here,
// so ordinary traffic can be told apart without decoding anything.
func (w *World) TokenPrefix() string { return "Bearer " + w.jwtHead + "." }

// TokenSession returns the session of a token signed with this deployment's key,
// expired or not.
func (w *World) TokenSession(authorization string, now time.Time) (sid uint32, ok bool) {
	t := w.readToken(authorization, now)
	return t.sid, t.sealed
}

// Issued reports whether an Authorization header carries credentials from this world:
// any token signed with its key, forged ones included, or a leaked secret.
func (w *World) Issued(authorization string) bool {
	scheme, value, _ := strings.Cut(authorization, " ")
	if strings.EqualFold(scheme, "Basic") {
		b, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(clip(value, 512)))
		return len(w.Keys.Scan(b)) > 0
	}
	return w.signed(strings.TrimSpace(value))
}
