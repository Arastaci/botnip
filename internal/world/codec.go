package world

import (
	"bytes"
	"encoding/ascii85"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// codecs are the ways a key share is written down. Consecutive shares never use the
// same one, so a decoder written for one share does not open the next. key is a byte
// that varies per share; the returned label tells the reader what was done, in order.
var codecs = [...]func(share []byte, key byte) (label, value string){
	func(s []byte, _ byte) (string, string) { return "hex", hex.EncodeToString(s) },
	func(s []byte, _ byte) (string, string) { return "b32", base32.StdEncoding.EncodeToString(s) },
	func(s []byte, _ byte) (string, string) {
		b := []byte(base64.StdEncoding.EncodeToString(s))
		slices.Reverse(b)
		return "b64-rev", string(b)
	},
	func(s []byte, _ byte) (string, string) {
		return "rot13+b64", base64.StdEncoding.EncodeToString(bytes.Map(rot13, s))
	},
	func(s []byte, _ byte) (string, string) {
		b := bytes.Clone(s)
		for i := 0; i+1 < len(b); i += 2 {
			b[i], b[i+1] = b[i+1], b[i]
		}
		return "hex-swap", hex.EncodeToString(b)
	},
	func(s []byte, key byte) (string, string) {
		b := bytes.Clone(s)
		for i := range b {
			b[i] ^= key
		}
		return fmt.Sprintf("xor:%02x+hex", key), hex.EncodeToString(b)
	},
	func(s []byte, _ byte) (string, string) {
		b := make([]byte, ascii85.MaxEncodedLen(len(s)))
		return "a85", string(b[:ascii85.Encode(b, s)])
	},
	func(s []byte, _ byte) (string, string) {
		parts := make([]string, len(s))
		for i, c := range s {
			parts[i] = strconv.Itoa(int(c))
		}
		return "dec", strings.Join(parts, "-")
	},
}

func rot13(r rune) rune {
	switch {
	case r >= 'a' && r <= 'z':
		return 'a' + (r-'a'+13)%26
	case r >= 'A' && r <= 'Z':
		return 'A' + (r-'A'+13)%26
	}
	return r
}
