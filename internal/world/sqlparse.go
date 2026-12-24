package world

import (
	"slices"
	"strconv"
	"strings"
)

type tokenKind uint8

const (
	tokEnd tokenKind = iota
	tokString
	tokNumber
	tokWord // text is lower case unless it was quoted
	tokOp
	tokBad // text is the lexer's error, raised when the parser gets there
)

type sqlToken struct {
	kind       tokenKind
	text       string
	start, end int
}

// parser turns the query, from its first string literal on, into functions that
// evaluate it. Errors travel as panics of type sqlError.
type parser struct {
	w         *World
	q         string
	toks      []sqlToken
	i         int
	depth     int
	when      phase     // latest phase of what was parsed since operand reset it
	anyName   bool      // inside a SELECT ... FROM, whose columns are not known
	late      *sqlError // first error PostgreSQL finds only after parsing
	denied    *sqlError // first relation the role may not read; found last of all
	union     []expr
	intersect bool
	limit     int
	offset    int
}

func (p *parser) lex(i int) {
	add := func(kind tokenKind, text string, end int) {
		p.toks = append(p.toks, sqlToken{kind, text, i, end})
		i = end
	}
	// cut ends the token list with an error about everything from i to end.
	cut := func(what string, end int) {
		add(tokBad, what+` at or near "`+clip(p.q[i:end], 60)+`"`, len(p.q))
	}
	literal := func(rest string, skip int, quote byte, escapes bool, kind tokenKind, what string) {
		if s, n := quoted(rest[skip:], quote, escapes); n > 0 {
			add(kind, s, i+skip+n)
		} else {
			cut("unterminated quoted "+what, len(p.q))
		}
	}
	for i < len(p.q) {
		rest := p.q[i:]
		c := rest[0]
		switch {
		case strings.IndexByte(" \t\n\r\f\v", c) >= 0:
			i++
		case strings.HasPrefix(rest, "--"):
			if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
				i += nl
			} else {
				i = len(p.q)
			}
		case strings.HasPrefix(rest, "/*"):
			if n := commentLen(rest); n > 0 {
				i += n
			} else {
				cut("unterminated /* comment", len(p.q))
			}
		case c == '\'':
			literal(rest, 0, '\'', false, tokString, "string")
		case (c == 'e' || c == 'E') && len(rest) > 1 && rest[1] == '\'':
			literal(rest, 1, '\'', true, tokString, "string")
		case c == '"':
			literal(rest, 0, '"', false, tokWord, "identifier")
		case c == '$' && dollarTag(rest) != "":
			tag := dollarTag(rest)
			if n := strings.Index(rest[len(tag):], tag); n >= 0 {
				add(tokString, rest[len(tag):len(tag)+n], i+n+2*len(tag))
			} else {
				cut("unterminated dollar-quoted string", len(p.q))
			}
		case isDigit(c) || c == '.' && len(rest) > 1 && isDigit(rest[1]):
			n := numberLen(rest)
			if hex := hexLen(rest); hex > 0 && p.w.postgres >= "16" {
				n = hex
			}
			if n < len(rest) && wordByte(rest[n]) {
				cut("trailing junk after numeric literal", i+n+1)
			} else {
				add(tokNumber, rest[:n], i+n)
			}
		case wordByte(c):
			n := 1
			for n < len(rest) && (wordByte(rest[n]) || rest[n] == '$') {
				n++
			}
			add(tokWord, strings.ToLower(rest[:n]), i+n)
		default:
			n := 1
			if len(rest) > 1 && slices.Contains(twoByteOps, rest[:2]) {
				n = 2
			}
			add(tokOp, rest[:n], i+n)
		}
	}
	add(tokEnd, "", len(p.q))
}

var twoByteOps = list("<=,>=,<>,!=,||,::,@@,&&,~*,!~")

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func wordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || isDigit(c) || c == '_' || c >= 0x80
}

// numberLen returns the length of the number s starts with: 12, 1.5, .5 or 1e3.
func numberLen(s string) int {
	n := 0
	run := func() {
		for n < len(s) && isDigit(s[n]) {
			n++
		}
	}
	run()
	if n < len(s) && s[n] == '.' {
		n++
		run()
	}
	if n+1 < len(s) && (s[n] == 'e' || s[n] == 'E') && isDigit(s[n+1]) {
		n++
		run()
	}
	return n
}

// hexLen returns the length of the number s starts with if it is like 0x1f, or 0.
func hexLen(s string) int {
	if len(s) < 3 || s[0] != '0' || s[1]|0x20 != 'x' {
		return 0
	}
	n := len(s) - len(strings.TrimLeft(s[2:], "0123456789abcdefABCDEF"))
	if n == 2 {
		return 0
	}
	return n
}

// commentLen returns the length of the possibly nested comment s starts with, or 0.
func commentLen(s string) int {
	depth := 0
	for i := 0; i+1 < len(s); i++ {
		switch s[i : i+2] {
		case "/*":
			depth++
			i++
		case "*/":
			depth--
			i++
			if depth == 0 {
				return i + 1
			}
		}
	}
	return 0
}

// quoted decodes the literal s starts with. n is its length, or 0 when it has no end.
func quoted(s string, quote byte, escapes bool) (text string, n int) {
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch {
		case escapes && s[i] == '\\' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
		case s[i] != quote:
			b.WriteByte(s[i])
		case i+1 < len(s) && s[i+1] == quote:
			i++
			b.WriteByte(quote)
		default:
			return b.String(), i + 1
		}
	}
	return "", 0
}

// dollarTag returns the $tag$ s starts with, or "".
func dollarTag(s string) string {
	end := strings.IndexByte(s[1:], '$')
	if end < 0 || strings.ContainsFunc(s[1:end+1], func(r rune) bool { return r < 0x80 && !wordByte(byte(r)) }) {
		return ""
	}
	return s[:end+2]
}

func (p *parser) peek() sqlToken {
	t := p.toks[p.i]
	if t.kind == tokBad {
		panic(sqlError{"SyntaxError", t.text, t.start, ""})
	}
	return t
}

// unexpected raises a syntax error at the next token.
func (p *parser) unexpected() {
	t := p.peek()
	if t.kind == tokEnd {
		panic(sqlError{"SyntaxError", "syntax error at end of input", len(p.q), ""})
	}
	panic(sqlError{"SyntaxError", `syntax error at or near "` + clip(p.q[t.start:t.end], 60) + `"`, t.start, ""})
}

func (p *parser) accept(kind tokenKind, any ...string) string {
	if t := p.peek(); t.kind == kind && slices.Contains(any, t.text) {
		p.i++
		return t.text
	}
	return ""
}

func (p *parser) word(any ...string) string { return p.accept(tokWord, any...) }
func (p *parser) op(any ...string) string   { return p.accept(tokOp, any...) }

func (p *parser) need(kind tokenKind, text string) {
	if p.accept(kind, text) == "" {
		p.unexpected()
	}
}

// later records an error PostgreSQL finds once the whole statement has parsed.
func (p *parser) later(e sqlError) {
	if p.late == nil {
		p.late = &e
	}
}

// statement parses everything after "status = " and returns the WHERE condition.
func (p *parser) statement() expr {
	cond := p.or()
	for p.peek().kind != tokEnd {
		if set := p.word("union", "intersect", "except"); set != "" {
			p.setOperation(set)
		} else if p.op(";") != "" {
			if p.peek().kind != tokEnd {
				panic(sqlError{"SyntaxError", "cannot insert multiple commands into a prepared statement", -1, ""})
			}
		} else if before := p.i; !p.clauses() || p.i == before {
			p.unexpected()
		}
	}
	if p.late != nil {
		panic(*p.late)
	}
	if p.denied != nil {
		panic(*p.denied)
	}
	return cond
}

func (p *parser) setOperation(kind string) {
	p.word("all", "distinct")
	wrapped := p.op("(") != ""
	p.need(tokWord, "select")
	at := p.peek().start
	defer p.scope()()
	items := p.items()
	p.from()
	if p.word("where") != "" {
		p.or()
	}
	if wrapped {
		p.need(tokOp, ")")
	}
	if len(items) != len(sqlColumns) {
		p.later(sqlError{"SyntaxError", "each " + strings.ToUpper(kind) + " query must have the same number of columns", at, ""})
	}
	if kind == "union" {
		p.union = items
	}
	p.intersect = kind == "intersect"
}

// scope lets unknown column names pass while a SELECT with a FROM clause is parsed.
// The returned function ends it.
func (p *parser) scope() func() {
	before := p.anyName
	depth := 0
	for _, t := range p.toks[p.i:] {
		if t.kind == tokOp && t.text == "(" {
			depth++
		} else if t.kind == tokOp && t.text == ")" {
			depth--
		}
		if depth < 0 || depth == 0 && t.kind == tokWord && t.text == "union" {
			break
		}
		if depth == 0 && t.kind == tokWord && t.text == "from" {
			p.anyName = true
		}
	}
	return func() { p.anyName = before }
}

// clauses parses GROUP BY, HAVING, ORDER BY, LIMIT and OFFSET. It reports false when
// something else comes first.
func (p *parser) clauses() bool {
	any, grouped := false, false
	for {
		at := p.peek().start
		switch p.word("group", "having", "order", "limit", "offset") {
		case "group":
			p.need(tokWord, "by")
			for more := true; more; more = p.op(",") != "" {
				t := p.peek()
				p.or()
				p.position("GROUP BY", t)
				grouped = grouped || t.text == "1" || t.text == "id"
			}
			if !grouped {
				p.later(errGrouping(p.w.noun))
			}
		case "having":
			p.or()
			if !grouped {
				p.later(errGrouping(p.w.noun))
			}
		case "order":
			p.need(tokWord, "by")
			for more := true; more; more = p.op(",") != "" {
				t := p.peek()
				p.or()
				p.position("ORDER BY", t)
				p.word("asc", "desc")
			}
		case "limit":
			n := p.count()
			if p.op(",") != "" {
				panic(sqlError{"SyntaxError", "LIMIT #,# syntax is not supported", at, "Use separate LIMIT and OFFSET clauses."})
			}
			p.limit = n
		case "offset":
			p.offset = p.count()
		default:
			return any
		}
		any = true
	}
}

// count parses the operand of LIMIT or OFFSET.
func (p *parser) count() int {
	e := env{}
	return int(min(max(cast(p.concat()(&e), "bigint").n, 0), 1e6))
}

// position checks an ORDER BY or GROUP BY item that is the single token t.
func (p *parser) position(clause string, t sqlToken) {
	if p.toks[p.i-1] != t {
		return
	}
	n, err := strconv.Atoi(t.text)
	switch {
	case t.kind == tokString, t.kind == tokNumber && err != nil:
		p.later(sqlError{"SyntaxError", "non-integer constant in " + clause, t.start, ""})
	case t.kind == tokNumber && (n < 1 || n > len(sqlColumns)):
		p.later(sqlError{"InvalidColumnReference", clause + " position " + clip(t.text, 20) + " is not in select list", t.start, ""})
	case t.kind == tokWord && p.union != nil && !slices.Contains(sqlColumns, t.text): // only output columns are left
		p.later(sqlError{"UndefinedColumn", `column "` + clip(t.text, 60) + `" does not exist`, t.start, ""})
	}
}

// items parses a comma-separated list of expressions.
func (p *parser) items() []expr {
	p.word("distinct", "all")
	var out []expr
	for {
		if p.op("*") != "" {
			out = append(out, opaque)
		} else {
			out = append(out, p.or())
		}
		if p.word("as") != "" {
			p.name()
		}
		if p.op(",") == "" {
			return out
		}
	}
}

// name consumes any identifier.
func (p *parser) name() string {
	t := p.peek()
	if t.kind != tokWord {
		p.unexpected()
	}
	p.i++
	return t.text
}

var sqlViews = list("pg_user,pg_shadow,pg_roles,pg_group,pg_tables,pg_views,pg_indexes,pg_settings,pg_stat_activity,pg_stat_user_tables,pg_statio_user_tables,pg_stats")

// from parses an optional FROM clause. A function in it is evaluated by the returned
// expression; any relation is one the database role may not read.
func (p *parser) from() (scan expr) {
	if p.word("from") == "" {
		return nil
	}
	t := p.peek()
	switch {
	case t.kind == tokWord && p.toks[p.i+1].text == "(":
		scan = p.primary()
	case t.kind == tokWord:
		p.relation()
	case t.text != "(":
		p.unexpected()
	}
	// Aliases, joins and conditions change nothing now; only their shape matters.
	for depth := 0; ; p.i++ {
		switch t := p.peek(); {
		case t.kind == tokEnd && depth > 0:
			p.unexpected()
		case t.kind == tokEnd, depth == 0 && t.kind == tokOp && (t.text == ")" || t.text == ";"):
			return scan
		case t.kind == tokOp && t.text == "(":
			depth++
		case t.kind == tokOp && t.text == ")":
			depth--
		case depth == 0 && t.kind == tokWord && slices.Contains(fromEnd, t.text):
			return scan
		}
	}
}

var fromEnd = list("where,group,having,order,limit,offset,union,intersect,except")

func (p *parser) relation() {
	at := p.peek().start
	schema, name := "", p.name()
	for p.op(".") != "" {
		schema, name = name, p.name()
	}
	kind, exists := "table", false
	switch schema {
	case "", "public", "pg_catalog":
		exists = strings.HasPrefix(name, "pg_") || name == p.w.noun || slices.Contains(sqlTables, name)
		if slices.Contains(sqlViews, name) {
			kind = "view"
		}
	case "information_schema":
		kind, exists = "view", true
	}
	if schema != "" && !exists {
		name = schema + "." + name
	}
	if !exists {
		p.later(sqlError{"UndefinedTable", `relation "` + clip(name, 60) + `" does not exist`, at, ""})
	} else if p.denied == nil {
		p.denied = &sqlError{"InsufficientPrivilege", "permission denied for " + kind + " " + clip(name, 60), -1, ""}
	}
}

func (p *parser) or() expr {
	if p.depth++; p.depth > maxDepth {
		panic(errTooDeep)
	}
	defer func() { p.depth-- }()
	parts := []operand{p.operand(p.and)}
	for p.word("or") != "" {
		parts = append(parts, p.operand(p.and))
	}
	return chain("OR", true, parts)
}

func (p *parser) and() expr {
	parts := []operand{p.operand(p.not)}
	for p.word("and") != "" {
		parts = append(parts, p.operand(p.not))
	}
	return chain("AND", false, parts)
}

// operand parses one side of AND or OR and notes when it gets evaluated.
func (p *parser) operand(rule func() expr) operand {
	before, at := p.when, p.peek().start
	p.when = folded
	e := rule()
	o := operand{e, at, p.when}
	p.when = max(p.when, before)
	return o
}

// after notes that the expression being parsed waits for phase ph.
func (p *parser) after(ph phase) { p.when = max(p.when, ph) }

func (p *parser) not() expr {
	negate := false
	for p.word("not") != "" {
		negate = !negate
	}
	at := p.peek().start
	l := p.comparison()
	if !negate {
		return l
	}
	return func(e *env) val { return not(truth(l(e), "NOT", at)) }
}

func (p *parser) comparison() expr {
	var l expr
	if p.i == 0 {
		// The query's own condition, with whatever was glued to its literal.
		literal := p.concat()
		p.after(perRow)
		l = func(e *env) val {
			v := literal(e)
			return val{kind: valBool, b: v.kind != valNull && v.text() == e.status}
		}
	} else {
		l = p.concat()
		at := p.peek().start
		if op := p.op("=", "<>", "!=", "<=", ">=", "<", ">"); op != "" {
			any := p.word("any", "some", "all") != ""
			a, b := l, p.concat()
			l = func(e *env) val { return compare(op, a(e), b(e), at) }
			if any {
				l = opaque
			}
		} else {
			l = p.membership(l)
		}
	}
	for p.word("is") != "" {
		negate := p.word("not") != ""
		what, a := p.word("null", "true", "false", "unknown"), l
		if what == "" {
			p.unexpected()
		}
		l = func(e *env) val {
			v := a(e)
			is := v.kind == valNull
			if what == "true" || what == "false" {
				is = v.kind == valBool && v.b == (what == "true")
			}
			return val{kind: valBool, b: is != negate}
		}
	}
	return l
}

// membership parses LIKE, IN and BETWEEN after l.
func (p *parser) membership(l expr) expr {
	start, at := p.i, p.peek().start
	negate := p.word("not") != ""
	var test expr
	switch p.word("like", "ilike", "between", "in") {
	case "like":
		pattern := p.concat()
		test = func(e *env) val { return matchLike(l(e), pattern(e)) }
	case "ilike":
		pattern := p.concat()
		test = func(e *env) val { return matchLike(lower(l(e)), lower(pattern(e))) }
	case "between":
		low := p.concat()
		p.need(tokWord, "and")
		high := p.concat()
		test = chain("AND", false, []operand{
			{func(e *env) val { return compare(">=", l(e), low(e), at) }, at, folded},
			{func(e *env) val { return compare("<=", l(e), high(e), at) }, at, folded},
		})
	case "in":
		p.need(tokOp, "(")
		if t := p.peek(); t.kind == tokWord && t.text == "select" {
			p.subselect()
			return opaque
		}
		var parts []operand
		for _, item := range p.items() {
			parts = append(parts, operand{func(e *env) val { return compare("=", l(e), item(e), at) }, at, folded})
		}
		p.need(tokOp, ")")
		test = chain("OR", true, parts)
	default:
		p.i = start
		return l
	}
	if negate {
		return func(e *env) val { return not(test(e)) }
	}
	return test
}

func (p *parser) concat() expr {
	l := p.sum()
	for {
		op := p.op("||", "&&", "@@", "~*", "!~", "~", "#", "&", "|", "^")
		if op == "" {
			return l
		}
		a, b := l, p.sum()
		l = func(e *env) val {
			x, y := a(e), b(e)
			switch {
			case x.kind == valNull || y.kind == valNull:
				return val{}
			case op != "||" || x.kind == valOpaque || y.kind == valOpaque:
				return val{kind: valOpaque}
			}
			return str(x.text() + y.text())
		}
	}
}

func (p *parser) sum() expr {
	l := p.product()
	for {
		at := p.peek().start
		op := p.op("+", "-")
		if op == "" {
			return l
		}
		l = arithmetic(op, l, p.product(), at)
	}
}

func (p *parser) product() expr {
	l := p.unary()
	for {
		at := p.peek().start
		op := p.op("*", "/", "%")
		if op == "" {
			return l
		}
		l = arithmetic(op, l, p.unary(), at)
	}
}

func (p *parser) unary() expr {
	sign, signed := 1.0, false
	for {
		op := p.op("-", "+")
		if op == "" {
			break
		}
		signed = true
		if op == "-" {
			sign = -sign
		}
	}
	l := p.primary()
	for {
		if p.op("::") != "" {
			typ, a := p.typeName(), l
			l = func(e *env) val { return cast(a(e), typ) }
		} else if p.op("[") != "" {
			p.items()
			p.need(tokOp, "]")
			l = opaque
		} else {
			break
		}
	}
	if !signed {
		return l
	}
	return func(e *env) val {
		v := cast(l(e), "integer")
		v.n *= sign
		return v
	}
}

// typeName parses a type such as int, varchar(10) or double precision.
func (p *parser) typeName() string {
	name := p.name()
	p.word("precision", "varying")
	if p.op("(") != "" {
		p.items()
		p.need(tokOp, ")")
	}
	return name
}

// Words that cannot start an expression.
var reserved = list("all,and,as,asc,by,desc,distinct,else,end,except,from,group,having,in,intersect,into,is,like,limit,offset,on,or,order,select,then,union,using,when,where,with")

func (p *parser) primary() expr {
	t := p.peek()
	switch {
	case t.kind == tokString:
		p.i++
		v := val{kind: valString, s: t.text, pos: t.start}
		return func(*env) val { return v }
	case t.kind == tokNumber:
		p.i++
		v := val{kind: valNumber, wide: strings.ContainsAny(t.text, ".eE") && hexLen(t.text) == 0}
		if hexLen(t.text) > 0 {
			n, _ := strconv.ParseInt(t.text, 0, 64)
			v.n = float64(n)
		} else {
			v.n, _ = strconv.ParseFloat(t.text, 64) // the lexer only passes numbers; one out of range is infinite
		}
		return func(*env) val { return v }
	case p.op("@@", "@", "~") != "": // prefix operators; the first is what @@version starts with
		p.primary()
		return opaque
	case p.op("(") != "":
		if t := p.peek(); t.kind == tokWord && t.text == "select" {
			value, _ := p.subselect()
			return value
		}
		items := p.items()
		p.need(tokOp, ")")
		if len(items) > 1 {
			return opaque
		}
		return items[0]
	case t.kind != tokWord || slices.Contains(reserved, t.text):
		p.unexpected()
	}
	p.i++
	switch t.text {
	case "null":
		return func(*env) val { return val{} }
	case "true", "false":
		v := val{kind: valBool, b: t.text == "true"}
		return func(*env) val { return v }
	case "case":
		return p.caseWhen()
	case "cast":
		p.need(tokOp, "(")
		a := p.or()
		p.need(tokWord, "as")
		typ := p.typeName()
		p.need(tokOp, ")")
		return func(e *env) val { return cast(a(e), typ) }
	case "exists":
		p.need(tokOp, "(")
		_, exists := p.subselect()
		return exists
	case "array":
		p.need(tokOp, "[")
		p.items()
		p.need(tokOp, "]")
		return opaque
	case "date", "time", "timestamp", "timestamptz", "interval":
		if p.peek().kind == tokString {
			p.i++
			return opaque
		}
	}
	table, name := "", t.text
	for p.op(".") != "" {
		table, name = name, p.name()
	}
	if p.op("(") == "" {
		return p.identifier(table, name, t.start)
	}
	var args []expr
	if name == "extract" { // EXTRACT(year FROM x)
		p.name()
		p.need(tokWord, "from")
	}
	for p.op(")") == "" {
		p.word("distinct", "both", "leading", "trailing")
		switch {
		case p.op("*") != "":
			args = append(args, opaque)
		case name == "position": // position(a IN b): not a test for membership
			args = append(args, p.concat())
		default:
			args = append(args, p.or())
		}
		// SUBSTRING(x FROM 1 FOR 1) is the comma form in other words.
		if p.op(",") == "" && p.word("from", "for", "in") == "" && p.peek().text != ")" {
			p.unexpected()
		}
	}
	if name == "char" { // a type name here, not a function as in other databases
		p.unexpected()
	}
	if !slices.Contains(immutable, name) {
		p.after(once)
	}
	return p.w.function(name, args, t.start)
}

// identifier is a name without parentheses. Rows are not looked at, so apart from
// the status a column only knows whether it is null.
func (p *parser) identifier(table, name string, at int) expr {
	switch name {
	case "current_user", "session_user", "user", "current_role", "current_schema", "current_catalog":
		p.after(once)
		return p.w.function(name, nil, at)
	case "current_date", "current_time", "current_timestamp", "localtime", "localtimestamp":
		return opaque
	}
	p.after(perRow)
	switch {
	case p.anyName:
	case table != "" && table != p.w.noun:
		p.later(sqlError{"UndefinedTable", `missing FROM-clause entry for table "` + clip(table, 60) + `"`, at, ""})
	case !slices.Contains(sqlColumns, name) && !slices.Contains(sqlHidden, name):
		p.later(sqlError{"UndefinedColumn", `column "` + clip(name, 60) + `" does not exist`, at, ""})
	case name == "status":
		return func(e *env) val { return str(e.status) }
	case name == "deleted_at": // the query selects rows where it is null
		return func(*env) val { return val{} }
	}
	return opaque
}

// caseWhen parses the rest of a CASE expression. Only the chosen branch is evaluated.
func (p *parser) caseWhen() expr {
	var subject expr
	if t := p.peek(); t.kind != tokWord || t.text != "when" {
		subject = p.or()
	}
	type arm struct {
		when, then expr
		at         int
	}
	var arms []arm
	for p.word("when") != "" {
		at := p.peek().start
		when := p.or()
		p.need(tokWord, "then")
		arms = append(arms, arm{when, p.or(), at})
	}
	if arms == nil {
		p.unexpected()
	}
	otherwise := func(*env) val { return val{} }
	if p.word("else") != "" {
		otherwise = p.or()
	}
	p.need(tokWord, "end")
	return func(e *env) val {
		for _, a := range arms {
			v := a.when(e)
			if subject != nil {
				v = compare("=", subject(e), v, a.at)
			}
			if truth(v, "CASE/WHEN", a.at).b {
				return a.then(e)
			}
		}
		return otherwise(e)
	}
}

// subselect parses a SELECT up to and including the closing parenthesis. value is its
// first column; exists is whether it returns a row.
func (p *parser) subselect() (value, exists expr) {
	at := p.peek().start - 1
	p.need(tokWord, "select")
	p.after(once)
	defer p.scope()()
	items := p.items()
	if len(items) > 1 {
		p.later(sqlError{"SyntaxError", "subquery must return only one column", at, ""})
	}
	scan := p.from()
	where := func(*env) val { return val{kind: valBool, b: true} }
	if p.word("where") != "" {
		where = p.or()
	}
	saved := *p
	p.clauses()
	p.limit, p.offset = saved.limit, saved.offset
	several := false
	for p.word("union") != "" {
		p.word("all")
		p.need(tokWord, "select")
		p.items()
		p.from()
		if p.word("where") != "" {
			p.or()
		}
		several = true
	}
	p.need(tokOp, ")")
	exists = func(e *env) val {
		if scan != nil {
			scan(e)
		}
		return val{kind: valBool, b: truth(where(e), "WHERE", -1).b}
	}
	return func(e *env) val {
		if !exists(e).b {
			return val{}
		}
		if several {
			panic(sqlError{"CardinalityViolation", "more than one row returned by a subquery used as an expression", -1, ""})
		}
		v := items[0](e)
		v.pos = 0 // a result column has a type
		return v
	}, exists
}
