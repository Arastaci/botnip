package world

import (
	"cmp"
	"crypto/md5"
	"encoding/hex"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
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
	typ  string // type of s when it is not text
	pos  int    // place of an untyped string literal in the query, 0 for typed values

	tuple *tuple // what a row or an array is made of
}

// env is one evaluation of an expression: for one row, or for all that share a status.
type env struct {
	status  string
	row     *record
	cells   []val   // the row if it is one of a view
	group   []*env  // rows that a total like max(x) is about
	grouped bool    // there is a group, though it may be empty
	count   int     // size of the group, which may leave out rows
	keys    []val   // what the row is sorted by
	sleep   float64 // seconds slept so far
	blind   bool    // a column was asked for without a row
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
		if v.s != "" { // as the table has it, 12.50
			return v.s
		}
		return strconv.FormatFloat(v.n, 'f', -1, 64)
	}
	return v.s
}

// output is the value as it is printed. As a text, a boolean is written out.
func (v val) output() string {
	if v.kind == valBool {
		return strconv.FormatBool(v.b)[:1]
	}
	return v.text()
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
	case v.kind == valNumber && v.typ != "":
		return v.typ
	case v.kind == valNumber && v.wide:
		return "numeric"
	case v.kind == valNumber:
		return "integer"
	case v.kind == valNull || v.pos > 0:
		return "unknown"
	case v.typ != "":
		return v.typ
	}
	return "text"
}

// textual reports whether v works like text: identifiers, times and rows do not.
func (v val) textual() bool {
	return v.kind == valString && v.typ != typeUUID && !v.temporal() && v.tuple == nil && !strings.HasPrefix(v.typ, "json")
}

func (v val) temporal() bool { return v.typ == "date" || strings.HasPrefix(v.typ, "timestamp") }

// as gives the literal v the type of the column value it meets.
func (v val) as(typ string) val {
	switch typ {
	case typeUUID:
		if !isUUID(v.s) {
			panic(sqlError{`invalid input syntax for type uuid: "` + clip(v.s, 200) + `"`, v.pos, ""})
		}
		v.s = strings.ToLower(v.s)
	case typeStamp, "date", "timestamp with time zone":
		if _, err := time.Parse(time.DateOnly, clip(strings.TrimSpace(v.s), 10)); err != nil {
			panic(sqlError{"invalid input syntax for type " + strings.TrimSuffix(typ, " without time zone") +
				`: "` + clip(v.s, 200) + `"`, v.pos, ""})
		}
		v.s = strings.Replace(strings.TrimSpace(v.s), "T", " ", 1)
	}
	v.typ, v.pos = typ, 0
	return v
}

func isUUID(s string) bool {
	_, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	return err == nil && len(strings.ReplaceAll(s, "-", "")) == 32
}

// truth reads v, which stands at pos, as a condition of op.
func truth(v val, op string, pos int) val {
	switch {
	case v.kind == valString && v.pos > 0:
		return cast(v, "boolean")
	case v.kind == valNumber || v.kind == valString:
		panic(sqlError{"argument of " + op + " must be type boolean, not type " + v.typeName(), pos, ""})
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
			panic(sqlError{"operator is not unique: unknown " + op + " unknown", at, "Could not choose a best candidate operator. " + hintCasts})
		}
		if x.pos > 0 {
			x = cast(x, y.typeName())
		} else if y.pos > 0 {
			y = cast(y, x.typeName())
		}
		if x.kind != valNumber || y.kind != valNumber {
			panic(errOperator(x.typeName(), op, y.typeName(), at))
		}
		x.s, y.s = "", ""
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
				panic(sqlError{"division by zero", -1, ""})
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
	if a.kind == valString && b.kind == valString {
		switch {
		case a.pos > 0 && b.pos == 0:
			a = a.as(b.typ)
		case b.pos > 0 && a.pos == 0:
			b = b.as(a.typ)
		case a.textual() != b.textual() || a.temporal() != b.temporal():
			panic(errOperator(a.typeName(), op, b.typeName(), at))
		}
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

// same compares like =, but takes NULL for a value.
func same(a, b val, at int) val {
	if a.kind == valNull || b.kind == valNull {
		return val{kind: valBool, b: a.kind == b.kind}
	}
	return compare("=", a, b, at)
}

func lower(v val) val {
	v.s = strings.ToLower(v.s)
	return v
}

// matchLike is LIKE. op is what error messages call it.
func (p *parser) matchLike(op string, v, pattern val, at int) val {
	if !v.known() || !pattern.known() {
		return val{}
	}
	if !v.textual() || !pattern.textual() {
		panic(errOperator(v.typeName(), op, pattern.typeName(), at))
	}
	s, pat := v.text(), pattern.text()
	i, j, star, mark := 0, 0, -1, 0 // star is the last %, mark where its match ends
	p.spend(len(s))
	for i < len(s) {
		switch {
		case j < len(pat) && pat[j] == '%':
			star, mark = j, i
			j++
		case j < len(pat) && (pat[j] == '_' || pat[j] == s[i]):
			i++
			j++
		case star >= 0:
			p.spend(j - star)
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
func cast(v val, typ string) val { return castAt(v, typ, -1) }

// castAt is cast for a conversion that stands at a place in the query.
func castAt(v val, typ string, at int) val {
	if !v.known() {
		return v
	}
	if v.kind == valString && !v.textual() {
		to := cmp.Or(numericTypes[typ], map[string]string{"bool": "boolean", "boolean": "boolean"}[typ])
		if to != "" {
			panic(sqlError{"cannot cast type " + v.typ + " to " + to, at, ""})
		}
	}
	fail := func(name string) {
		pos := -1
		if v.pos > 0 {
			pos = v.pos
		}
		panic(sqlError{"invalid input syntax for type " + name + `: "` + clip(v.text(), 200) + `"`, pos, ""})
	}
	if name := numericTypes[typ]; name != "" {
		wide := !strings.HasSuffix(name, "int") && name != "integer"
		if v.kind == valString {
			s := strings.TrimSpace(v.s)
			n, err := strconv.ParseFloat(s, 64)
			if err != nil || !wide && strings.ContainsAny(s, ".eEnN") {
				fail(name)
			}
			return val{kind: valNumber, n: n, wide: wide, typ: name}
		}
		if v.kind == valBool && v.b {
			v.n = 1
		}
		if !wide {
			v.n = math.Round(v.n)
		}
		return val{kind: valNumber, n: v.n, wide: wide, typ: name}
	}
	switch typ {
	case "text", "varchar", "character", "char", "bpchar", "name":
		return str(v.text())
	case "uuid":
		if v.kind == valString {
			return v.as(typeUUID)
		}
	case "regtype", "regclass", "json", "jsonb", "xml", "bytea", "inet":
		return str(v.text())
	case "timestamp", "timestamptz", "date":
		if v.kind == valString && v.typ != typeStamp {
			v = v.as(typeStamp)
		}
		if typ == "date" {
			v.s, v.typ = clip(v.s, len(time.DateOnly)), "date"
		}
		return v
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

var (
	// Functions of other databases. PostgreSQL's error about them tells which one it is.
	foreignFunctions = list("benchmark,extractvalue,group_concat,if,ifnull,load_file,randomblob,sleep,sqlite_version,updatexml")
	// Functions PostgreSQL has but that are not emulated, by their beginning or whole name.
	// The API's role may not call them.
	deniedFunctions = regexp.MustCompile(`^(array|bit|convert|cursor|database|date|dblink|get|has|inet|jsonb?|lo|make|pg|query|regexp|row|schema|set|string|table|to|ts|txid|xml)_|` +
		`^(age|dblink|decode|encode|format|gen_random_uuid|generate_series|initcap|lpad|mod|power|random|repeat|rpad|setseed|sha224|sha256|sha384|sha512|split_part|timezone|translate|unnest|xpath)$`)
	numberFunctions = map[string]func(float64) float64{
		"abs": math.Abs, "ceil": math.Ceil, "ceiling": math.Ceil, "floor": math.Floor, "round": math.Round, "sqrt": math.Sqrt, "trunc": math.Trunc,
	}
	// Functions of a text that are, with the number of their arguments if it is fixed.
	textFunctions = map[string]int{
		"ascii": 1, "btrim": 0, "char_length": 1, "character_length": 1, "left": 2, "length": 1, "lower": 1, "ltrim": 0, "md5": 1,
		"octet_length": 1, "position": 2, "replace": 3, "reverse": 1, "right": 2, "rtrim": 0, "strpos": 2, "substr": 0, "substring": 0, "trim": 0, "upper": 1,
	}
	// Functions of any value that are.
	valueFunctions = map[string]int{"chr": 1, "convert_to": 2, "pg_sleep": 1, "quote_ident": 1, "quote_literal": 1}
	// What current_setting returns, besides the version.
	settings = map[string]string{
		"search_path": `"$user", public`, "server_encoding": "UTF8", "client_encoding": "UTF8", "timezone": "Etc/UTC", "port": "5432",
		"is_superuser": "off", "statement_timeout": "5s", "standard_conforming_strings": "on",
	}
)

// function calls name.
func (p *parser) function(name string, args []expr, at int) expr {
	w := p.w
	db := w.database()
	now := val{kind: valString, typ: "timestamp with time zone", s: p.t.now.UTC().Format("2006-01-02 15:04:05.000000+00")}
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
		unknown := slices.ContainsFunc(v, func(x val) bool { return x.kind == valOpaque })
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
		case "concat", "concat_ws":
			by, rest := "", v
			switch {
			case unknown:
				return val{kind: valOpaque}
			case name == "concat":
			case len(v) == 0:
				panic(errFunction(name, v, at))
			case v[0].kind == valNull:
				return val{}
			default:
				by, rest = v[0].text(), v[1:]
			}
			var parts []string
			for _, x := range rest {
				if x.known() {
					parts = append(parts, x.output())
				}
			}
			return p.joined(parts, by)
		case "row_to_json", "to_json", "to_jsonb":
			switch {
			case len(v) == 0 || name == "row_to_json" && !unknown && !null && (v[0].tuple == nil || v[0].tuple.names == nil):
				panic(errFunction(name, v, at))
			case unknown:
				return val{kind: valOpaque}
			case null:
				return val{}
			}
			return p.json(v[0], name == "to_jsonb")
		case "array_to_string":
			switch {
			case unknown:
				return val{kind: valOpaque}
			case null:
				return val{}
			case len(v) < 2 || v[0].tuple == nil:
				panic(errFunction(name, v, at))
			}
			var parts []string
			for _, x := range v[0].tuple.cells {
				if x.known() {
					parts = append(parts, x.text())
				}
			}
			return p.joined(parts, v[1].text())
		case "nullif":
			if len(v) == 2 && !unknown && compare("=", v[0], v[1], at).b {
				return val{}
			} else if len(v) == 2 {
				return v[0]
			}
		case "now", "current_timestamp", "transaction_timestamp", "statement_timestamp", "clock_timestamp":
			return now
		case "localtimestamp":
			return val{kind: valString, typ: typeStamp, s: strings.TrimSuffix(now.s, "+00")}
		case "current_date":
			return val{kind: valString, typ: "date", s: now.s[:len(time.DateOnly)]}
		case "current_query":
			return str(p.q)
		case "pg_backend_pid":
			return val{kind: valNumber, n: float64(1000 + w.stream(domainMetric, 3, uint32(p.t.now.Unix()/600)).n(28_000))}
		case "pg_typeof", "current_setting", "has_table_privilege":
			n := len(v)
			switch {
			case unknown:
				return val{kind: valOpaque}
			case name == "pg_typeof" && n == 1:
				return str(v[0].typeName())
			case name == "current_setting" && n > 0 && v[0].kind == valString:
				return w.setting(v[0].s)
			case name == "has_table_privilege" && n >= 2 && !null:
				table := strings.TrimPrefix(strings.ToLower(v[n-2].text()), "public.")
				if table != w.noun && otherTables[table] == nil {
					panic(sqlError{`relation "` + clip(table, 60) + `" does not exist`, -1, ""})
				}
				return val{kind: valBool, b: table == w.noun && strings.EqualFold(strings.TrimSpace(v[n-1].text()), "select")}
			}
		}
		if f := numberFunctions[name]; f != nil && len(v) > 0 {
			switch {
			case null:
				return val{}
			case unknown:
				return val{kind: valOpaque}
			case v[0].kind != valNumber && v[0].pos == 0:
				panic(errFunction(name, v, at))
			}
			x := val{kind: valNumber, n: cast(v[0], "numeric").n, wide: v[0].wide}
			if len(v) == 1 {
				x.n = f(x.n)
				return x
			}
			digits := int(min(max(cast(v[1], "integer").n, 0), 16))
			x.n, x.wide = f(x.n*math.Pow10(digits))/math.Pow10(digits), true
			x.s = strconv.FormatFloat(x.n, 'f', digits, 64)
			return x
		}
		arity, ofText := textFunctions[name]
		if !ofText {
			arity = valueFunctions[name]
		}
		switch {
		case slices.Contains(otherAggregates, name):
			return val{kind: valOpaque}
		case !ofText && arity == 0 && deniedFunctions.MatchString(name):
			panic(sqlError{"permission denied for function " + clip(name, 60), -1, ""})
		case !ofText && arity == 0, len(v) == 0, arity > 0 && len(v) != arity:
			panic(errFunction(clip(name, 60), v, at))
		case null:
			return val{}
		case unknown:
			return val{kind: valOpaque}
		case name == "position": // position(a IN b) is strpos(b, a)
			return textFunction("strpos", []val{v[1], v[0]})
		case ofText && !v[0].textual():
			panic(errFunction(name, v, at))
		case name == "replace":
			old, new := v[1].text(), v[2].text()
			if old == "" {
				return v[0]
			}
			p.spend(strings.Count(v[0].text(), old) * len(new))
			fallthrough
		case ofText:
			p.spend(len(v[0].text()))
			return textFunction(name, v)
		}
		switch name {
		case "pg_sleep":
			e.sleep += max(cast(v[0], "float8").n, 0)
			return str("")
		case "chr":
			return str(string(rune(cast(v[0], "integer").n)))
		case "quote_literal":
			return str("'" + strings.ReplaceAll(v[0].text(), "'", "''") + "'")
		case "convert_to":
			return val{kind: valString, typ: "bytea", s: `\x` + hex.EncodeToString([]byte(v[0].text()))}
		}
		return str(v[0].text()) // quote_ident of a plain name
	}
}

// textFunction computes one of textFunctions.
func textFunction(name string, v []val) val {
	s := v[0].text()
	number := func(n int) val { return val{kind: valNumber, n: float64(n)} }
	switch name {
	case "ascii":
		for _, r := range s {
			return number(int(r))
		}
		return number(0)
	case "lower":
		return str(strings.ToLower(s))
	case "upper":
		return str(strings.ToUpper(s))
	case "md5":
		sum := md5.Sum([]byte(s))
		return str(hex.EncodeToString(sum[:]))
	case "octet_length":
		return number(len(s))
	case "substr", "substring":
		return substring(s, v[1:])
	case "replace":
		return str(strings.ReplaceAll(s, v[1].text(), v[2].text()))
	case "strpos":
		before, _, found := strings.Cut(s, v[1].text())
		if !found {
			return number(0)
		}
		return number(utf8.RuneCountInString(before) + 1)
	case "reverse":
		r := []rune(s)
		slices.Reverse(r)
		return str(string(r))
	case "left", "right":
		r := []rune(s)
		n := int(min(max(cast(v[1], "integer").n, -1e6), 1e6))
		if n < 0 { // all but that many
			n = max(len(r)+n, 0)
		}
		if n = min(n, len(r)); name == "right" {
			return str(string(r[len(r)-n:]))
		}
		return str(string(r[:n]))
	case "trim", "btrim", "ltrim", "rtrim":
		cut := " "
		if len(v) > 1 {
			cut = v[1].text()
		}
		if name != "rtrim" {
			s = strings.TrimLeft(s, cut)
		}
		if name != "ltrim" {
			s = strings.TrimRight(s, cut)
		}
		return str(s)
	}
	return number(utf8.RuneCountInString(s)) // length and its other names
}

// setting is what current_setting returns.
func (w *World) setting(name string) val {
	switch name = strings.ToLower(name); name {
	case "server_version":
		return str(w.postgres + " (Debian " + w.postgres + "-1.pgdg120+1)")
	case "server_version_num":
		major, minor, _ := strings.Cut(w.postgres, ".")
		return str(major + "00" + strings.Repeat("0", 2-len(minor)) + minor)
	case "data_directory", "config_file", "hba_file", "ident_file", "log_directory":
		panic(sqlError{`permission denied to examine "` + name + `"`, -1,
			`DETAIL:  Only roles with privileges of the "pg_read_all_settings" role may examine this parameter.`})
	}
	if s, ok := settings[name]; ok {
		return str(s)
	}
	panic(sqlError{`unrecognized configuration parameter "` + clip(name, 60) + `"`, -1, ""})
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
			panic(sqlError{"negative substring length not allowed", -1, ""})
		}
		to = min(from+n, to)
	}
	from = max(from, 0)
	if from >= to {
		return str("")
	}
	return str(string(r[int(from):int(to)]))
}
