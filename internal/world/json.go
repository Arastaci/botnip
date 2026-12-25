package world

import (
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// object is a JSON object as key, value, key, value. encoding/json would sort a map
// and escape < and >, which gives a Go service away behind another stack's headers.
type object []any

// literal is an object whose keys are fixed by a standard, whatever the key case.
type literal object

// number is a value already written as a JSON number.
type number string

// key spells a snake_case key in this deployment's case.
func (w *World) key(s string) string {
	if !w.camel || strings.IndexByte(s, '_') < 0 {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '_' && i+1 < len(s) {
			i++
			c = s[i] - 'a' + 'A'
		}
		b = append(b, c)
	}
	return string(b)
}

func (w *World) appendJSON(b []byte, v any) []byte {
	switch v := v.(type) {
	case string:
		return appendQuoted(b, v)
	case *string: // like string, but putting it into an object allocates nothing
		return appendQuoted(b, *v)
	case number:
		return append(b, v...)
	case int:
		return strconv.AppendInt(b, int64(v), 10)
	case uint32:
		return strconv.AppendUint(b, uint64(v), 10)
	case bool:
		return strconv.AppendBool(b, v)
	case time.Time:
		if v.IsZero() {
			return append(b, "null"...)
		}
		return append(v.UTC().AppendFormat(append(b, '"'), time.RFC3339), '"')
	case object:
		return w.appendMembers(b, v, w.key)
	case literal:
		return w.appendMembers(b, object(v), func(s string) string { return s })
	case []object:
		b = append(b, '[')
		for i, e := range v {
			if i > 0 {
				b = append(b, ',')
			}
			b = w.appendJSON(b, e)
		}
		return append(b, ']')
	default: // nil
		return append(b, "null"...)
	}
}

func (w *World) appendMembers(b []byte, o object, key func(string) string) []byte {
	b = append(b, '{')
	for i := 0; i < len(o); i += 2 {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(appendQuoted(b, key(o[i].(string))), ':')
		b = w.appendJSON(b, o[i+1])
	}
	return append(b, '}')
}

func appendQuoted(b []byte, s string) []byte {
	b = append(b, '"')
	if plain(s) {
		return append(append(b, s...), '"')
	}
	for i, r := range s {
		switch {
		case r == '"' || r == '\\':
			b = append(b, '\\', byte(r))
		case r == '\n':
			b = append(b, '\\', 'n')
		case r == '\t':
			b = append(b, '\\', 't')
		case r < 0x20:
			b = append(b, '\\', 'u', '0', '0', hexits[r>>4], hexits[r&15])
		case r == utf8.RuneError && !utf8.ValidString(s[i:min(i+3, len(s))]):
			b = append(b, `\ufffd`...)
		default:
			b = utf8.AppendRune(b, r)
		}
	}
	return append(b, '"')
}

// plain reports whether s can be quoted as it is, as nearly all strings can.
func plain(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c >= utf8.RuneSelf || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}
