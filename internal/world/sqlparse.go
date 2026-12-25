package world

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"strings"
	"sync"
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
	w       *World
	t       *table
	ctx     context.Context
	q       string
	toks    []sqlToken
	i       int
	depth   int
	when    phase // latest phase of what was parsed since operand reset it
	scope   scope
	total   bool      // an aggregate function was parsed since a SELECT reset it
	members bool      // and it was not count(*)
	where   bool      // this is a condition, not something a SELECT returns
	late    *sqlError // first error PostgreSQL finds only after parsing
	behind  *sqlError // an unknown name in the ORDER BY of a UNION; found after its types
	denied  *sqlError // first relation the role may not read; found last of all
	unions  []*selection
	order   []orderKey
	limit   int
	offset  int
	nothing bool // INTERSECT leaves no row
	built   int  // bytes, see spend
}

// scope says what a column name can mean.
type scope struct {
	own   bool              // in a SELECT that reads just the table
	view  *rowset           // in one that reads just this
	parts map[string]string // relations that the view joins, by the names they have in the query
	any   bool              // in one that reads something else
	names []string          // columns of that, if they are known
	alias string            // of the relation
}

// relation is the name that stands for a whole row.
func (p *parser) relation() string {
	switch {
	case p.scope.alias != "":
		return p.scope.alias
	case p.scope.view != nil:
		return p.scope.view.name
	case p.scope.any:
		return ""
	}
	return p.w.noun
}

// columns returns those of the relation that names refer to here.
func (p *parser) columns() (names []string, columns []expr) {
	switch {
	case p.scope.view != nil:
		for i := range p.scope.view.columns {
			columns = append(columns, cell(i))
		}
		return p.scope.view.columns, columns
	case p.scope.any && p.scope.names == nil:
		return []string{"?column?"}, []expr{opaque}
	case p.scope.any:
		for range p.scope.names {
			columns = append(columns, opaque)
		}
		return p.scope.names, columns
	}
	for _, name := range columnNames {
		columns = append(columns, tableColumn(name))
	}
	return columnNames, columns
}

// cell is a column of a view.
func cell(i int) expr {
	return func(e *env) val {
		if i < len(e.cells) {
			return e.cells[i]
		}
		return val{kind: valOpaque}
	}
}

// tableColumn is a column of the table.
func tableColumn(name string) expr {
	switch name {
	case "status":
		return func(e *env) val { return val{kind: valString, s: e.status, typ: columnTypes[name]} }
	case "deleted_at": // the query selects rows where it is null
		return func(*env) val { return val{} }
	}
	return func(e *env) val { return e.column(name) }
}

// wholeRow is the name of a relation where a column is expected.
func (p *parser) wholeRow() expr {
	names, columns := p.columns()
	typ := "record"
	if p.scope.view == nil {
		typ = p.w.noun
	}
	return func(e *env) val {
		cells := make([]val, len(columns))
		for i, c := range columns {
			if cells[i] = c(e); cells[i].kind == valOpaque {
				return cells[i]
			}
		}
		p.spend(len(cells) * valBytes)
		return val{kind: valString, typ: typ, s: p.tupleText(cells, "(", ")"), tuple: &tuple{names, cells}}
	}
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
			if at := strings.IndexByte("bfnrt", s[i]); at >= 0 {
				b.WriteByte("\b\f\n\r\t"[at])
			} else {
				b.WriteByte(s[i])
			}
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
		panic(sqlError{t.text, t.start, ""})
	}
	return t
}

// unexpected raises a syntax error at the next token.
func (p *parser) unexpected() {
	t := p.peek()
	if t.kind == tokEnd {
		panic(sqlError{"syntax error at end of input", len(p.q), ""})
	}
	panic(sqlError{`syntax error at or near "` + clip(p.q[t.start:t.end], 60) + `"`, t.start, ""})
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
	p.where = true
	cond := p.or()
	p.where = false
	outer := cond
	for p.peek().kind != tokEnd {
		if set := p.word("union", "intersect", "except"); set != "" {
			if more := p.setOperation(set); more != nil {
				before := outer
				outer = func(e *env) val {
					return val{kind: valBool, b: truth(before(e), "WHERE", -1).b || truth(more(e), "WHERE", -1).b}
				}
			}
		} else if p.op(";") != "" {
			if p.peek().kind != tokEnd {
				panic(sqlError{"cannot insert multiple commands into a prepared statement", -1, ""})
			}
		} else if !p.grouping(nil) && !p.ordering(nil) {
			p.unexpected()
		}
	}
	if p.late != nil {
		panic(*p.late)
	}
	if p.denied != nil {
		panic(*p.denied)
	}
	if p.nothing {
		return func(*env) val { return val{} }
	}
	return outer
}

// setOperation parses what follows UNION, INTERSECT or EXCEPT. If it is a UNION that
// adds rows of the table as they are, it returns their condition: a row that the query
// already has is not repeated.
func (p *parser) setOperation(kind string) expr {
	all := p.word("all", "distinct") == "all"
	wrapped := p.op("(") != ""
	p.need(tokWord, "select")
	start := p.i
	s := p.selection(wrapped)
	if wrapped {
		p.need(tokOp, ")")
	}
	if len(s.items) != len(sqlColumns) {
		p.later(sqlError{"each " + strings.ToUpper(kind) + " query must have the same number of columns", p.toks[start].start, ""})
	}
	p.nothing = p.nothing || kind == "intersect"
	if kind != "union" {
		return nil
	}
	if s.paged() && !all && s.limit < 0 && s.offset == 0 {
		var columns strings.Builder
		for _, t := range p.toks[start:min(start+2*len(sqlColumns), len(p.toks))] {
			columns.WriteString(t.text)
		}
		if columns.String() == strings.Join(sqlColumns, ",")+"from" {
			return s.where
		}
	}
	p.unions = append(p.unions, s)
	return nil
}

// selection parses a SELECT after that word. ORDER BY and LIMIT only belong to it if it
// is in parentheses.
func (p *parser) selection(wrapped bool) *selection {
	scope, total, members, where := p.scope, p.total, p.members, p.where
	p.scope, p.total, p.members, p.where = p.lookAhead(), false, false, false
	s := &selection{p: p, limit: -1, where: func(*env) val { return val{kind: valBool, b: true} }}
	p.items(s)
	reads := p.peek().text == "from" // otherwise its names mean what they mean outside
	var on []expr
	if reads && p.scope.parts != nil {
		on = p.join()
	} else {
		s.source = p.from()
	}
	switch {
	case !reads || s.source != nil:
	case p.scope.own:
		s.t = p.t
	case p.scope.view != nil:
		s.view = p.scope.view
	default: // several relations: no row matches
		s.view = &rowset{read: func() ([][]val, int) { return nil, 0 }}
	}
	if p.word("where") != "" {
		p.where = true
		s.where = p.or()
		p.where = false
	}
	for _, condition := range on {
		where := s.where
		s.where = func(e *env) val {
			if !truth(condition(e), "JOIN/ON", -1).b {
				return val{kind: valBool}
			}
			return where(e)
		}
	}
	p.grouping(s)
	if wrapped {
		p.ordering(s)
	}
	s.total, s.members = p.total, p.members
	p.scope, p.total, p.members, p.where = scope, total, members, where
	return s
}

// lookAhead finds the FROM clause of the SELECT that starts here.
func (p *parser) lookAhead() scope {
	depth := 0
	for i := p.i; i < len(p.toks); i++ {
		t := p.toks[i]
		if t.kind == tokOp && t.text == "(" {
			depth++
		} else if t.kind == tokOp && t.text == ")" {
			depth--
		}
		if depth < 0 || depth == 0 && t.kind == tokWord && t.text == "union" {
			break
		}
		if depth > 0 || t.kind != tokWord || t.text != "from" {
			continue
		}
		return p.reads(i + 1)
	}
	return p.scope // no FROM: names mean what they mean outside
}

// at returns token i, or the end of the input if i is past it: looking ahead may run
// off the end.
func (p *parser) at(i int) sqlToken { return p.toks[min(i, len(p.toks)-1)] }

// reads tells what the FROM clause at token i, if it is only one relation, lets names mean.
func (p *parser) reads(i int) scope {
	from := i
	if p.at(i).kind == tokOp && p.at(i).text == "(" && p.at(i+1).text == "select" {
		if v, end := p.derived(i + 2); v != nil {
			if alias, ok := p.alone(end); ok {
				return scope{view: v, alias: alias}
			}
		}
		return scope{any: true}
	}
	if p.at(i).kind != tokWord {
		return scope{any: true}
	}
	schema := ""
	if p.at(i+1).text == "." {
		schema = p.at(i).text
		i += 2
	}
	name := p.at(i).text
	alias, ok := p.alone(i + 1)
	switch public := schema == "" || schema == "public"; {
	case !ok && joinable[name] != "":
		return p.several(from)
	case public && name == p.w.noun:
		return scope{own: true, alias: alias}
	case public && otherTables[name] != nil:
		return scope{any: true, names: otherTables[name], alias: alias}
	default:
		if v := p.w.catalog(schema, name); v != nil {
			return scope{view: v, alias: alias}
		}
	}
	return scope{any: true}
}

// several is what the FROM clause at token i lets names mean if it joins relations of the
// catalog.
func (p *parser) several(i int) scope {
	var relations []string
	parts := map[string]string{}
	for {
		schema := ""
		if p.at(i+1).text == "." {
			schema = p.at(i).text
			i += 2
		}
		name := p.at(i).text
		if joinable[name] == "" || schema != "" && schema != joinable[name] || slices.Contains(relations, name) ||
			len(relations) > 0 && joinable[name] != joinable[relations[0]] {
			return scope{any: true}
		}
		relations = append(relations, name)
		i++
		alias := p.alias(&i)
		parts[cmp.Or(alias, name)] = name
		// Go on behind the next comma or JOIN.
		for depth := 0; ; i++ {
			t := p.at(i)
			if t.kind == tokEnd || depth == 0 && (t.kind == tokOp && (t.text == ")" || t.text == ";") || t.kind == tokWord && slices.Contains(fromEnd, t.text)) {
				return scope{view: p.w.joined(relations), parts: parts}
			}
			if depth == 0 && (t.kind == tokOp && t.text == "," || t.kind == tokWord && t.text == "join") {
				i++
				break
			}
			if t.kind == tokOp && t.text == "(" {
				depth++
			} else if t.kind == tokOp && t.text == ")" {
				depth--
			}
		}
	}
}

// alias reads the optional alias of a relation at token i and moves i behind it.
func (p *parser) alias(i *int) (alias string) {
	if p.at(*i).kind == tokWord && p.at(*i).text == "as" {
		*i++
	}
	if t := p.at(*i); t.kind == tokWord && !slices.Contains(fromEnd, t.text) && !slices.Contains(joins, t.text) {
		alias = t.text
		*i++
	}
	return alias
}

// alone reports whether the FROM clause ends at token i, but for an alias.
func (p *parser) alone(i int) (alias string, ok bool) {
	alias = p.alias(&i)
	t := p.at(i)
	return alias, t.kind == tokEnd || t.kind == tokOp && (t.text == ")" || t.text == ";") || t.kind == tokWord && slices.Contains(fromEnd, t.text)
}

// derived parses the SELECT in parentheses whose first token after that word is i, and
// goes back. end is the token behind it.
func (p *parser) derived(i int) (v *rowset, end int) {
	if p.depth++; p.depth > maxDepth {
		panic(errTooDeep)
	}
	before, when := p.i, p.when
	defer func() {
		p.i, p.when = before, when
		p.depth--
	}()
	p.i = i
	s := p.selection(true)
	if p.op(")") == "" {
		return nil, 0
	}
	return &rowset{columns: s.names, read: sync.OnceValues(func() ([][]val, int) {
		var e env
		return s.slice(&e, 0, scanRows), s.size(&e)
	})}, p.i
}

var joins = list("cross,full,inner,join,left,natural,on,right,tablesample,using")

// grouping parses GROUP BY and HAVING of s, or of the API's own query if s is nil. It
// reports false when something else comes first.
func (p *parser) grouping(s *selection) bool {
	any, grouped := false, s != nil
	for {
		switch p.word("group", "having") {
		case "group":
			p.need(tokWord, "by")
			for more := true; more; more = p.op(",") != "" {
				first := p.i
				if s != nil {
					s.by = append(s.by, p.output("GROUP BY", s))
					continue
				}
				p.or()
				grouped = p.position("GROUP BY", first, len(sqlColumns)) == 1 || grouped || p.toks[first].text == "id"
			}
		case "having":
			if h := p.or(); s != nil {
				s.having = h
			}
		default:
			return any
		}
		if !grouped {
			p.later(errGrouping(p.w.noun))
		}
		any = true
	}
}

// ordering parses ORDER BY, LIMIT and OFFSET of s, or of the whole query if s is nil. It
// reports false when something else comes first.
func (p *parser) ordering(s *selection) bool {
	order, limit, offset := &p.order, &p.limit, &p.offset
	if s != nil {
		order, limit, offset = &s.order, &s.limit, &s.offset
	}
	any := false
	for {
		at := p.peek().start
		switch p.word("order", "limit", "offset") {
		case "order":
			*order = p.orderBy(func() expr {
				if s != nil {
					return p.output("ORDER BY", s)
				}
				first := p.i
				of := p.or()
				if n := p.position("ORDER BY", first, len(sqlColumns)); n > 0 {
					return tableColumn(sqlColumns[n-1])
				}
				if t := p.toks[first]; p.i == first+1 && t.kind == tokWord && p.unions != nil && !slices.Contains(sqlColumns, t.text) {
					// Only the output columns are left.
					p.behind = &sqlError{`column "` + clip(t.text, 60) + `" does not exist`, t.start, ""}
				}
				return of
			})
		case "limit":
			n := p.count()
			if p.op(",") != "" {
				panic(sqlError{"LIMIT #,# syntax is not supported", at, "Use separate LIMIT and OFFSET clauses."})
			}
			*limit = n
		case "offset":
			*offset = p.count()
		default:
			return any
		}
		any = true
	}
}

// orderBy parses what follows ORDER, whose expressions item parses.
func (p *parser) orderBy(item func() expr) (keys []orderKey) {
	p.need(tokWord, "by")
	for more := true; more; more = p.op(",") != "" {
		first := p.i
		key := orderKey{of: item()}
		created := p.i == first+1 && p.toks[first].text == "created_at"
		key.desc = p.word("asc", "desc") == "desc"
		key.natural = created && key.desc
		if p.word("nulls") != "" {
			key.nulls, key.natural = p.word("first", "last"), false
		}
		keys = append(keys, key)
	}
	return keys
}

// output parses an item of ORDER BY or GROUP BY: an expression, or the number or name of
// one of the columns that s returns.
func (p *parser) output(clause string, s *selection) expr {
	first := p.i
	if t := p.peek(); t.kind == tokWord {
		next := p.toks[first+1]
		single := next.kind == tokEnd || next.kind == tokWord || next.text == "," || next.text == ")" || next.text == ";"
		known, _ := p.columns()
		if i := slices.Index(s.names, t.text); i >= 0 && single && (clause == "ORDER BY" || !slices.Contains(known, t.text)) {
			p.i++
			return s.items[i]
		}
	}
	of := p.or()
	if n := p.position(clause, first, len(s.items)); n > 0 {
		return s.items[n-1]
	}
	return of
}

// count parses the operand of LIMIT or OFFSET.
func (p *parser) count() int {
	e := env{}
	return int(min(max(cast(p.concat()(&e), "bigint").n, 0), 1e6))
}

// position checks an ORDER BY or GROUP BY item, from the token first on, if it is a single
// token but for parentheses. When that is the number of one of the columns, it returns it.
func (p *parser) position(clause string, first, columns int) int {
	i := first
	for p.toks[i].text == "(" {
		i++
	}
	if p.i-1 != 2*i-first {
		return 0
	}
	t := p.toks[i]
	n, err := strconv.Atoi(t.text)
	switch {
	case t.kind == tokString, t.kind == tokNumber && err != nil:
		p.later(sqlError{"non-integer constant in " + clause, t.start, ""})
	case t.kind == tokNumber && (n < 1 || n > columns):
		p.later(sqlError{clause + " position " + clip(t.text, 20) + " is not in select list", t.start, ""})
	case t.kind == tokNumber:
		return n
	}
	return 0
}

// items parses what s returns.
func (p *parser) items(s *selection) {
	s.distinct = p.word("distinct", "all") == "distinct"
	for {
		first, at := p.i, p.peek().start
		if p.peek().kind == tokWord && p.toks[first+1].text == "." && p.toks[first+2].text == "*" {
			p.i += 2
		}
		if p.op("*") != "" {
			names, columns := p.columns()
			s.names, s.items = append(s.names, names...), append(s.items, columns...)
			for range columns {
				s.at = append(s.at, at)
			}
		} else {
			item := p.or()
			name := p.label(first)
			if t := p.peek(); p.word("as") != "" || t.kind == tokWord && !slices.Contains(reserved, t.text) {
				name = p.name()
			}
			s.names, s.items, s.at = append(s.names, name), append(s.items, item), append(s.at, at)
		}
		if p.op(",") == "" {
			return
		}
	}
}

// label is what PostgreSQL calls a column made of the tokens from first on.
func (p *parser) label(first int) string {
	i := first
	for p.toks[i+1].text == "." && p.toks[i+2].kind == tokWord {
		i += 2
	}
	if next := p.toks[i+1].text; p.toks[i].kind == tokWord && (i+1 == p.i || next == "(" || next == "::") {
		return p.toks[i].text
	}
	return "?column?"
}

// list parses a comma-separated list of expressions.
func (p *parser) list() (out []expr) {
	for more := true; more; more = p.op(",") != "" {
		out = append(out, p.or())
	}
	return out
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

// sqlViews are views of the catalog, there to tell them from tables and from nothing.
var sqlViews = list("pg_user,pg_shadow,pg_roles,pg_group,pg_tables,pg_views,pg_indexes,pg_settings,pg_stat_activity,pg_stat_user_tables," +
	"pg_statio_user_tables,pg_stats,applicable_roles,check_constraints,column_privileges,columns,constraint_column_usage,constraint_table_usage," +
	"domains,element_types,enabled_roles,key_column_usage,parameters,referential_constraints,role_column_grants,role_routine_grants," +
	"role_table_grants,routine_privileges,routines,schemata,sequences,table_constraints,table_privileges,tables,triggers,usage_privileges,views")

// from parses an optional FROM clause. A function in it is evaluated by the returned
// expression. What reads several relations returns nothing, or what the role may not read.
func (p *parser) from() (scan expr) {
	if p.word("from") == "" {
		return nil
	}
	t := p.peek()
	switch {
	case t.kind == tokWord && p.toks[p.i+1].text == "(":
		scan = p.primary()
	case t.kind == tokWord && p.scope.view == nil:
		p.table()
	case t.kind != tokWord && t.text != "(":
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
		case depth == 0 && t.text == "join" || depth == 0 && t.text == ",":
			if next := p.toks[p.i+1]; next.kind == tokWord && p.toks[p.i+2].text != "(" {
				p.i++
				p.table()
				p.i--
			}
		}
	}
}

// join parses a FROM clause that several has looked at, and returns its conditions.
func (p *parser) join() (on []expr) {
	p.need(tokWord, "from")
	for {
		for p.name(); p.op(".") != ""; {
			p.name()
		}
		p.alias(&p.i)
		if p.word("on") != "" {
			on = append(on, p.or())
		} else if p.word("using") != "" {
			p.need(tokOp, "(")
			p.list()
			p.need(tokOp, ")")
		}
		if p.op(",") != "" {
			continue
		}
		for p.word("cross", "full", "inner", "left", "natural", "outer", "right") != "" {
		}
		if p.word("join") == "" {
			return on
		}
	}
}

var fromEnd = list("where,group,having,order,limit,offset,union,intersect,except")

// table checks a name in a FROM clause.
func (p *parser) table() {
	at := p.peek().start
	schema, name := "", p.name()
	for p.op(".") != "" {
		schema, name = name, p.name()
	}
	kind, exists := "table", false
	switch schema {
	case "", "public", "pg_catalog":
		exists = strings.HasPrefix(name, "pg_") || name == p.w.noun || otherTables[name] != nil
		if slices.Contains(sqlViews, name) {
			kind = "view"
		}
	case "information_schema":
		kind, exists = "view", slices.Contains(sqlViews, name)
	}
	if schema != "" && !exists {
		name = schema + "." + name
	}
	if !exists {
		p.later(sqlError{`relation "` + clip(name, 60) + `" does not exist`, at, ""})
	} else if p.denied == nil && name != p.w.noun && p.w.catalog(schema, name) == nil {
		p.denied = &sqlError{"permission denied for " + kind + " " + clip(name, 60), -1, ""}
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
	for {
		at, a := p.peek().start, l
		if p.word("is") == "" {
			return l
		}
		negate := p.word("not") != ""
		if p.word("distinct") != "" {
			p.need(tokWord, "from")
			b := p.concat()
			l = func(e *env) val {
				v := same(a(e), b(e), at)
				v.b = v.b == negate
				return v
			}
			continue
		}
		what := p.word("null", "true", "false", "unknown")
		if what == "" {
			p.unexpected()
		}
		l = func(e *env) val {
			v := a(e)
			is := v.kind == valNull
			switch {
			case what == "true" || what == "false":
				is = v.kind == valBool && v.b == (what == "true")
			case v.tuple != nil && v.tuple.names != nil: // a row is one or the other if all its columns are
				is = !slices.ContainsFunc(v.tuple.cells, func(c val) bool { return c.known() != negate })
				return val{kind: valBool, b: is}
			}
			return val{kind: valBool, b: is != negate}
		}
	}
}

// membership parses LIKE, IN and BETWEEN after l.
func (p *parser) membership(l expr) expr {
	start, at := p.i, p.peek().start
	negate := p.word("not") != ""
	var test expr
	not := map[bool]string{true: "!"}[negate]
	switch p.word("like", "ilike", "between", "in") {
	case "like":
		pattern := p.concat()
		test = func(e *env) val { return p.matchLike(not+"~~", l(e), pattern(e), at) }
	case "ilike":
		pattern := p.concat()
		test = func(e *env) val { return p.matchLike(not+"~~*", lower(l(e)), lower(pattern(e)), at) }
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
			s, several := p.subselect(true)
			if several {
				return opaque
			}
			test = func(e *env) val { return s.has(l(e), e, at) }
			break
		}
		var parts []operand
		for _, item := range p.list() {
			parts = append(parts, operand{func(e *env) val { return compare("=", l(e), item(e), at) }, at, folded})
		}
		p.need(tokOp, ")")
		test = chain("OR", true, parts)
	default:
		p.i = start
		return l
	}
	if negate {
		return func(e *env) val {
			v := test(e)
			v.b = !v.b
			return v
		}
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
			s, t := x.text(), y.text()
			p.spend(len(s) + len(t))
			return str(s + t)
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
		if at := p.peek().start; p.op("::") != "" {
			typ, a := p.typeName(), l
			l = func(e *env) val { return castAt(a(e), typ, at) }
			if typ == "regclass" {
				l = func(e *env) val { return p.w.regclass(a(e)) }
			}
		} else if p.op("[") != "" {
			p.list()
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
		v.s = ""
		return v
	}
}

// typeName parses a type such as int, varchar(10) or double precision.
func (p *parser) typeName() string {
	name := p.name()
	p.word("precision", "varying")
	if p.op("(") != "" {
		p.list()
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
			s, several := p.subselect(true)
			if !several {
				return s.value
			}
			return func(e *env) val {
				if !s.exists(e).b {
					return val{}
				}
				panic(errSeveralRows)
			}
		}
		items := p.list()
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
		return func(e *env) val { return castAt(a(e), typ, t.start) }
	case "exists":
		p.need(tokOp, "(")
		s, _ := p.subselect(false)
		return s.exists
	case "array":
		if p.op("(") != "" {
			s, several := p.subselect(true)
			if several {
				return opaque
			}
			return func(e *env) val { return p.array(s.column(e)) }
		}
		p.need(tokOp, "[")
		items := p.list()
		p.need(tokOp, "]")
		return func(e *env) val {
			cells := make([]val, len(items))
			for i, item := range items {
				if cells[i] = item(e); cells[i].kind == valOpaque {
					return cells[i]
				}
			}
			return p.array(cells)
		}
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
	total := aggregate{name: name, at: t.start}
	for p.op(")") == "" {
		if p.word("distinct", "both", "leading", "trailing") == "distinct" {
			total.distinct = true
		}
		switch {
		case p.op("*") != "":
			if name != "count" {
				args = append(args, opaque)
			}
		case name == "position": // position(a IN b): not a test for membership
			args = append(args, p.concat())
		default:
			args = append(args, p.or())
		}
		if p.word("order") != "" {
			total.order = p.orderBy(p.or)
		}
		// SUBSTRING(x FROM 1 FOR 1) is the comma form in other words.
		if p.op(",") == "" && p.word("from", "for", "in") == "" && p.peek().text != ")" {
			p.unexpected()
		}
	}
	if name == "char" { // a type name here, not a function as in other databases
		p.unexpected()
	}
	if p.where && slices.Contains(setFunctions, name) {
		p.later(sqlError{"set-returning functions are not allowed in WHERE", t.start, ""})
	}
	if !slices.Contains(immutable, name) {
		p.after(once)
	}
	if slices.Contains(aggregates, name) {
		p.total, p.members = true, p.members || args != nil
		total.args = args
		return func(e *env) val {
			if !e.grouped {
				return val{kind: valOpaque}
			}
			return total.over(p, e)
		}
	}
	p.total = p.total || slices.Contains(otherAggregates, name)
	return p.function(name, args, t.start)
}

// setFunctions return several rows.
var setFunctions = list("generate_series,json_array_elements,json_array_elements_text,json_each,jsonb_array_elements," +
	"jsonb_array_elements_text,jsonb_each,pg_ls_dir,regexp_matches,regexp_split_to_table,string_to_table,unnest")

// otherAggregates are totals with a value nobody can read.
var otherAggregates = list("bool_and,bool_or,every,json_object_agg,jsonb_object_agg,xmlagg")

// identifier is a name without parentheses.
func (p *parser) identifier(table, name string, at int) expr {
	switch name {
	case "current_user", "session_user", "user", "current_role", "current_schema", "current_catalog",
		"current_date", "current_timestamp", "localtimestamp":
		p.after(once)
		return p.function(name, nil, at)
	case "current_time", "localtime":
		return opaque
	}
	p.after(perRow)
	unknown := sqlError{`column "` + clip(name, 60) + `" does not exist`, at, ""}
	view := p.scope.view
	switch {
	case p.scope.names != nil && !slices.Contains(p.scope.names, name):
		p.later(unknown)
	case p.scope.any:
	case p.scope.parts != nil:
		return p.joinedColumn(table, name, at)
	case table != "" && table != p.relation() && (view != nil || table != p.w.noun):
		p.later(sqlError{`missing FROM-clause entry for table "` + clip(table, 60) + `"`, at, ""})
	case view != nil && slices.Contains(view.columns, name):
		return cell(slices.Index(view.columns, name))
	case view == nil && slices.Contains(columnNames, name):
		return tableColumn(name)
	case table == "" && name == p.relation():
		return p.wholeRow()
	case view != nil:
		unknown.hint = similar(name, p.relation(), view.columns)
		p.later(unknown)
	default:
		if !p.scope.own { // inside, the outer table has the same candidates: too many for a hint
			unknown.hint = similar(name, p.w.noun, columnNames)
		}
		p.later(unknown)
	}
	return opaque
}

// joinedColumn is a column of one of the relations that are joined.
func (p *parser) joinedColumn(table, name string, at int) expr {
	part := p.scope.parts[table]
	if table != "" && part == "" {
		p.later(sqlError{`missing FROM-clause entry for table "` + clip(table, 60) + `"`, at, ""})
		return opaque
	}
	found := -1
	for i, column := range p.scope.view.columns {
		relation, column, _ := strings.Cut(column, ".")
		if column != name || part != "" && part != relation {
			continue
		}
		if found >= 0 {
			p.later(sqlError{`column reference "` + name + `" is ambiguous`, at, ""})
			return opaque
		}
		found = i
	}
	if found < 0 {
		column := `"` + clip(name, 60) + `"`
		if table != "" {
			column = clip(table+"."+name, 120)
		}
		p.later(sqlError{"column " + column + " does not exist", at, ""})
		return opaque
	}
	return cell(found)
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

// subselect parses a SELECT up to and including the closing parenthesis. single says
// that it may only have one column; several is whether others are added by UNION.
func (p *parser) subselect(single bool) (s *selection, several bool) {
	at := p.peek().start - 1
	p.need(tokWord, "select")
	p.after(once)
	s = p.selection(true)
	if single && len(s.items) > 1 {
		p.later(sqlError{"subquery must return only one column", at, ""})
	}
	for p.word("union") != "" {
		p.word("all")
		p.need(tokWord, "select")
		p.selection(true)
		several = true
	}
	p.need(tokOp, ")")
	return s, several
}
