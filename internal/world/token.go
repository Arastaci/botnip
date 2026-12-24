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

// readToken checks an Authorization header. sealed reports whether the token ID is
// one of ours and sid its session; problem is empty when the token is valid.
func (w *World) readToken(authorization string, now time.Time) (sid uint32, sealed bool, role, problem string) {
	const bad = "token signature verification failed"
	scheme, token, _ := strings.Cut(authorization, " ")
	token = strings.TrimSpace(token)
	if !strings.EqualFold(scheme, "Bearer") || token == "" {
		return 0, false, "", "missing bearer token"
	}
	dot := strings.LastIndexByte(token, '.')
	head, payload, ok := strings.Cut(token[:max(dot, 0)], ".")
	if !ok {
		return 0, false, "", "malformed token"
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if !decodeSegment(head, &header) || header.Alg != "HS256" ||
		!hmac.Equal([]byte(strings.TrimRight(token[dot+1:], "=")), []byte(w.sign(token[:dot]))) {
		return 0, false, "", bad
	}
	var claims struct {
		Role string  `json:"role"`
		ID   string  `json:"jti"`
		Exp  float64 `json:"exp"`
	}
	if !decodeSegment(payload, &claims) {
		return 0, false, "", "malformed token claims"
	}
	for _, h := range w.Keys.Scan([]byte(clip(claims.ID, 64))) {
		if h.Mark.Kind == mark.Token {
			sid, sealed = h.Mark.SID, true
		}
	}
	if claims.Exp != 0 && float64(now.Unix()) >= claims.Exp {
		return sid, sealed, claims.Role, "token expired"
	}
	return sid, sealed, claims.Role, ""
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
	sid, sealed, _, problem := w.readToken(authorization, now)
	return sid, sealed && (problem == "" || problem == "token expired")
}
