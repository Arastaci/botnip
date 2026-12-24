package world

import (
	"cmp"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

type valKind uint8

const (
	valNull   valKind = iota
	valOpaque         // some value, not known: comparisons with it select nothing
	valBool
	valNumber
	valString
)

type val struct {
	kind valKind
	b    bool
	n    float64
	wide bool // n is numeric rather than integer
	s    string
	pos  int // place of an untyped string literal in the query, 0 for typed values
}

// env is one evaluation of the condition, for the rows that have one status.
type env struct {
	status string
	sleep  float64 // seconds slept so far
}

type expr = func(*env) val

func opaque(*env) val { return val{kind: valOpaque} }

func str(s string) val { return val{kind: valString, s: s} }

// known reports whether v can be computed with.
func (v val) known() bool { return v.kind > valOpaque }

func (v val) text() string {
	switch v.kind {
	case valBool:
		return strconv.FormatBool(v.b)
	case valNumber:
		return strconv.FormatFloat(v.n, 'f', -1, 64)
	}
	return v.s
}

// any is the value as a field of a JSON row.
func (v val) any() any {
	if !v.known() {
		return nil
	}
	return v.text()
}

func (v val) typeName() string {
	switch {
	case v.kind == valBool:
		return "boolean"
	case v.kind == valNumber && v.wide:
		return "numeric"
	case v.kind == valNumber:
		return "integer"
	case v.kind == valNull || v.pos > 0:
		return "unknown"
	}
	return "text"
}

// truth reads v, which stands at pos, as a condition of op.
func truth(v val, op string, pos int) val {
	switch {
	case v.kind == valString && v.pos > 0:
		return cast(v, "boolean")
	case v.kind == valNumber || v.kind == valString:
		panic(sqlError{"DatatypeMismatch", "argument of " + op + " must be type boolean, not type " + v.typeName(), pos, ""})
	}
	return v
}

func not(v val) val {
	if v.kind == valBool {
		v.b = !v.b
	}
	return v
}

// phase is when PostgreSQL evaluates a condition. A probe that no row matches still
// fails or sleeps if it needs no column, unless a constant settles the answer first.
type phase uint8

const (
	folded phase = iota // while planning
	once                // when execution starts
	perRow
)

// Functions of constants that are computed while planning.
var immutable = list("ascii,char_length,character_length,chr,coalesce,length,lower,substr,substring,upper")

// operand is one side of an AND or OR.
type operand struct {
	eval expr
	at   int // its place in the query
	when phase
}

// chain is AND (stop false) or OR (stop true) with SQL's three-valued logic. Operands
// are evaluated by phase until one settles the answer.
func chain(op string, stop bool, parts []operand) expr {
	if len(parts) == 1 {
		return parts[0].eval
	}
	slices.SortStableFunc(parts, func(a, b operand) int { return cmp.Compare(a.when, b.when) })
	return func(e *env) val {
		out := val{kind: valBool, b: !stop}
		for _, p := range parts {
			v := truth(p.eval(e), op, p.at)
			if v.kind != valBool {
				out = val{}
			} else if v.b == stop {
				return v
			}
		}
		return out
	}
}

func arithmetic(op string, l, r expr, at int) expr {
	return func(e *env) val {
		x, y := l(e), r(e)
		if x.kind == valNull || y.kind == valNull {
			return val{}
		}
		if !x.known() || !y.known() {
			return val{kind: valOpaque}
		}
		if x.pos > 0 && y.pos > 0 {
			panic(sqlError{"AmbiguousFunction", "operator is not unique: unknown " + op + " unknown", at, "Could not choose a best candidate operator. " + hintCasts})
		}
		if x.pos > 0 {
			x = cast(x, y.typeName())
		} else if y.pos > 0 {
			y = cast(y, x.typeName())
		}
		if x.kind != valNumber || y.kind != valNumber {
			panic(errOperator(x.typeName(), op, y.typeName(), at))
		}
		a, b, wide := x.n, y.n, x.wide || y.wide
		switch op {
		case "+":
			a += b
		case "-":
			a -= b
		case "*":
			a *= b
		default:
			if b == 0 {
				panic(sqlError{"DivisionByZero", "division by zero", -1, ""})
			}
			if op == "%" {
				a = math.Mod(a, b)
			} else if a /= b; !wide {
				a = math.Trunc(a)
			}
		}
		return val{kind: valNumber, n: a, wide: wide}
	}
}

func compare(op string, a, b val, at int) val {
	if !a.known() || !b.known() {
		return val{}
	}
	if a.kind != b.kind { // an untyped literal takes the type of the other side
		switch {
		case a.pos > 0:
			a = cast(a, b.typeName())
		case b.pos > 0:
			b = cast(b, a.typeName())
		default:
			panic(errOperator(a.typeName(), op, b.typeName(), at))
		}
	}
	c := 0
	switch a.kind {
	case valString:
		c = strings.Compare(a.s, b.s)
	case valNumber:
		c = cmp.Compare(a.n, b.n)
	case valBool:
		if a.b != b.b {
			c = 1
		}
	}
	ok := false
	switch op {
	case "=":
		ok = c == 0
	case "<>", "!=":
		ok = c != 0
	case "<":
		ok = c < 0
	case ">":
		ok = c > 0
	case "<=":
		ok = c <= 0
	case ">=":
		ok = c >= 0
	}
	return val{kind: valBool, b: ok}
}

func lower(v val) val {
	v.s = strings.ToLower(v.s)
	return v
}

func matchLike(v, pattern val) val {
	if !v.known() || !pattern.known() {
		return val{}
	}
	s, pat := v.text(), pattern.text()
	i, j, star, mark := 0, 0, -1, 0 // star is the last %, mark where its match ends
	for i < len(s) {
		switch {
		case j < len(pat) && pat[j] == '%':
			star, mark = j, i
			j++
		case j < len(pat) && (pat[j] == '_' || pat[j] == s[i]):
			i++
			j++
		case star >= 0:
			mark++
			i, j = mark, star+1
		default:
			return val{kind: valBool}
		}
	}
	return val{kind: valBool, b: strings.Trim(pat[j:], "%") == ""}
}

// Names of the numeric types as error messages spell them.
var numericTypes = map[string]string{
	"int": "integer", "int4": "integer", "integer": "integer", "int8": "bigint", "bigint": "bigint",
	"int2": "smallint", "smallint": "smallint", "numeric": "numeric", "decimal": "numeric", "real": "real", "float4": "real",
	"float": "double precision", "float8": "double precision", "double": "double precision",
}

// cast converts v. Failing to is what error-based extraction reads its data from.
func cast(v val, typ string) val {
	if !v.known() {
		return v
	}
	fail := func(name string) {
		pos := -1
		if v.pos > 0 {
			pos = v.pos
		}
		panic(sqlError{"InvalidTextRepresentation", "invalid input syntax for type " + name + `: "` + clip(v.text(), 200) + `"`, pos, ""})
	}
	if name := numericTypes[typ]; name != "" {
		wide := !strings.HasSuffix(name, "int") && name != "integer"
		if v.kind == valString {
			s := strings.TrimSpace(v.s)
			n, err := strconv.ParseFloat(s, 64)
			if err != nil || !wide && strings.ContainsAny(s, ".eEnN") {
				fail(name)
			}
			return val{kind: valNumber, n: n, wide: wide}
		}
		if v.kind == valBool && v.b {
			v.n = 1
		}
		if !wide {
			v.n = math.Round(v.n)
		}
		return val{kind: valNumber, n: v.n, wide: wide}
	}
	switch typ {
	case "text", "varchar", "character", "char", "bpchar", "name":
		return str(v.text())
	case "bool", "boolean":
		switch v.kind {
		case valNumber:
			return val{kind: valBool, b: v.n != 0}
		case valBool:
			return v
		}
		switch strings.ToLower(strings.TrimSpace(v.s)) {
		case "t", "true", "y", "yes", "on", "1":
			return val{kind: valBool, b: true}
		case "f", "false", "n", "no", "off", "0":
			return val{kind: valBool}
		}
		fail("boolean")
	}
	return val{kind: valOpaque}
}

// Functions of other databases. PostgreSQL's error about them tells which one it is.
var foreignFunctions = list("benchmark,extractvalue,group_concat,if,ifnull,load_file,randomblob,sleep,sqlite_version,updatexml")

// function calls name. One that is not emulated has some value nobody can read.
func (w *World) function(name string, args []expr, at int) expr {
	db := strings.ReplaceAll(w.Slug, "-", "_")
	return func(e *env) val {
		v := make([]val, len(args))
		null := false
		for i, a := range args {
			v[i] = a(e)
			null = null || v[i].kind == valNull
		}
		if slices.Contains(foreignFunctions, name) {
			panic(errFunction(name, v, at))
		}
		switch name {
		case "version":
			return str("PostgreSQL " + w.postgres + " (Debian " + w.postgres + "-1.pgdg120+1) on x86_64-pc-linux-gnu, compiled by gcc (Debian 12.2.0-14) 12.2.0, 64-bit")
		case "current_user", "session_user", "user", "current_role":
			return str(db + "_reports")
		case "current_database", "current_catalog":
			return str(db + "_production")
		case "current_schema":
			return str("public")
		case "coalesce":
			for _, x := range v {
				if x.kind != valNull {
					return x
				}
			}
			return val{}
		case "concat":
			var b strings.Builder
			for _, x := range v {
				b.WriteString(x.text())
			}
			return str(b.String())
		}
		switch {
		case null:
			return val{}
		case len(v) == 0 || slices.ContainsFunc(v, func(x val) bool { return !x.known() }):
			return val{kind: valOpaque}
		}
		switch name {
		case "pg_sleep":
			e.sleep += max(cast(v[0], "float8").n, 0)
			return str("")
		case "chr":
			return str(string(rune(cast(v[0], "integer").n)))
		case "ascii", "length", "char_length", "character_length", "lower", "upper", "substring", "substr":
			if v[0].kind != valString {
				panic(errFunction(name, v, at))
			}
		default:
			return val{kind: valOpaque}
		}
		s := v[0].s
		switch name {
		case "ascii":
			r, size := utf8.DecodeRuneInString(s)
			if size == 0 {
				r = 0
			}
			return val{kind: valNumber, n: float64(r)}
		case "lower":
			return str(strings.ToLower(s))
		case "upper":
			return str(strings.ToUpper(s))
		case "substring", "substr":
			return substring(s, v[1:])
		}
		return val{kind: valNumber, n: float64(utf8.RuneCountInString(s))}
	}
}

// substring counts characters from 1 and lets the start lie before the text.
func substring(s string, args []val) val {
	if len(args) == 0 {
		return val{kind: valOpaque}
	}
	r := []rune(s)
	from := min(max(cast(args[0], "integer").n, -1e6), 1e6) - 1
	to := float64(len(r))
	if len(args) > 1 {
		n := cast(args[1], "integer").n
		if n < 0 {
			panic(sqlError{"SubstringError", "negative substring length not allowed", -1, ""})
		}
		to = min(from+n, to)
	}
	from = max(from, 0)
	if from >= to {
		return str("")
	}
	return str(string(r[int(from):int(to)]))
}
