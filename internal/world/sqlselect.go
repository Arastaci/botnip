package world

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
)

// maxBuilt is how many bytes a query may build or look at. A few nested calls would
// otherwise fill the memory or keep a processor busy.
const maxBuilt = 16 << 20

// spend accounts for work, and stops the query when it has done too much or nobody
// waits for it any more.
func (p *parser) spend(n int) {
	if p.built += n; p.built > maxBuilt || p.ctx.Err() != nil {
		panic(errTimeout)
	}
}

// selection is an injected SELECT from one relation, or from none.
type selection struct {
	p             *parser
	t             *table  // the relation, if it is the resource
	view          *rowset // the relation, if it is another
	source        expr    // function in its FROM clause, or nil
	items         []expr
	names         []string // of the items
	at            []int    // where they stand
	where         expr
	by            []expr // GROUP BY
	having        expr   // or nil
	order         []orderKey
	total         bool // there are totals like count(*): one row for each group, or for all
	members       bool // and some of them look into the rows
	distinct      bool
	limit, offset int

	cond  *condition      // where, judged
	done  bool            // scan has run,
	found []*env          // with this result
	count int             // of so many rows
	read  [][]val         // up to two rows and a nil, once they are read
	set   map[string]bool // texts of the first column, once they are looked up
	one   val             // one of them
}

// rowset is a relation besides the resource that the role can read: one of the catalog, or
// a SELECT in parentheses. It has size rows, of which read may only return the first.
type rowset struct {
	name    string
	columns []string
	read    func() (rows [][]val, size int)
}

func (s *selection) condition() *condition {
	if s.cond == nil {
		s.cond = judge(s.where, s.order)
	}
	return s.cond
}

func (s *selection) alone() bool { return s.t == nil && s.view == nil }

// paged reports whether the table finds the rows by itself, however many there are.
func (s *selection) paged() bool {
	return s.t != nil && s.by == nil && s.having == nil && !s.distinct
}

// scan reads the relation row by row and returns what the result is made of: rows, or
// groups of them, in order.
func (s *selection) scan(e *env) []*env {
	if s.done {
		return s.found
	}
	s.done = true
	var rows []*env
	size := 0
	if s.view != nil {
		var cells [][]val
		cells, size = s.view.read()
		for _, c := range cells {
			rows = append(rows, &env{cells: c})
		}
	} else {
		s.t.load()
		size = int(s.t.size)
		rows = envs(s.t.rows)
	}
	s.p.spend(len(rows) * envBytes)
	read := len(rows)
	whole := func(n int) int { // like table.count
		if n > pageMax && size > read {
			return int(int64(n) * int64(size) / int64(read))
		}
		return n
	}
	keep := func(test expr, clause string) {
		rows = slices.DeleteFunc(rows, func(r *env) bool {
			ok := truth(test(r), clause, -1).b
			e.sleep = max(e.sleep, r.sleep)
			return !ok
		})
	}
	keep(s.where, "WHERE")
	s.count = whole(len(rows))
	if s.by != nil || s.total {
		rows = s.groups(rows, whole)
		s.count = len(rows)
	}
	if s.having != nil {
		keep(s.having, "HAVING")
		s.count = len(rows)
	}
	inOrder(rows, s.order)
	if s.distinct {
		seen := map[string]bool{}
		rows = slices.DeleteFunc(rows, func(r *env) bool {
			k := s.rowKey(s.items, r)
			known := seen[k]
			seen[k] = true
			return known
		})
		s.count = len(rows)
	}
	s.found = rows
	return rows
}

const envBytes, valBytes = 160, 112

func envs(rows []*record) []*env {
	out := make([]*env, len(rows))
	for i, r := range rows {
		out[i] = &env{status: r.status, row: r}
	}
	return out
}

// groups makes one row of those that GROUP BY takes together.
func (s *selection) groups(rows []*env, whole func(int) int) []*env {
	if s.by == nil { // all are one group, even if there are none
		return []*env{{grouped: true, group: rows, count: whole(len(rows))}}
	}
	var out []*env
	groups := map[string]*env{}
	for _, r := range rows {
		k := s.rowKey(s.by, r)
		g := groups[k]
		if g == nil {
			g = &env{status: r.status, row: r.row, cells: r.cells, grouped: true}
			groups[k] = g
			out = append(out, g)
		}
		g.group = append(g.group, r)
	}
	for _, g := range out {
		g.count = whole(len(g.group))
	}
	if s.t == nil || s.condition().byRow {
		return out
	}
	// If it is all about the status, the numbers are known, and the API tells them too.
	exact := map[string]match{}
	for i, status := range statusNames {
		e := env{status: status}
		if k := s.rowKey(s.by, &e); e.blind {
			return out
		} else if s.cond.match.has(uint8(i)) {
			exact[k] |= 1 << i
		}
	}
	for k, g := range groups {
		g.count = int(s.t.w.count(s.t.sid, exact[k]))
	}
	return out
}

// rowKey is the same for rows in which the expressions have the same values.
func (s *selection) rowKey(of []expr, r *env) string {
	var b strings.Builder
	for _, x := range of {
		v := x(r)
		b.WriteByte('0' + byte(v.kind))
		b.WriteString(v.text())
		b.WriteByte(0)
	}
	s.p.spend(b.Len())
	return b.String()
}

// inOrder sorts rows by the keys. Equal ones stay as they are.
func inOrder(rows []*env, order []orderKey) {
	if len(order) == 0 {
		return
	}
	for _, r := range rows {
		r.keys = make([]val, len(order))
		for i, o := range order {
			r.keys[i] = o.of(r)
		}
	}
	slices.SortStableFunc(rows, func(a, b *env) int {
		for i, o := range order {
			x, y := a.keys[i], b.keys[i]
			n := rank(x, y)
			switch {
			case o.nulls != "" && x.known() != y.known():
				if n = 1; x.known() == (o.nulls == "last") {
					n = -1
				}
			case o.desc:
				n = -n
			}
			if n != 0 {
				return n
			}
		}
		return 0
	})
}

// rank compares two values of a column. NULL is larger than everything.
func rank(x, y val) int {
	switch {
	case !x.known() && !y.known():
		return 0
	case !x.known():
		return 1
	case !y.known():
		return -1
	case x.kind == valNumber:
		return cmp.Compare(x.n, y.n)
	}
	return strings.Compare(x.text(), y.text())
}

// size returns the number of rows.
func (s *selection) size(e *env) int {
	n := 1
	switch {
	case s.alone():
		if s.source != nil {
			s.source(e)
		}
		if !truth(s.where(e), "WHERE", -1).b {
			n = 0
		}
	case !s.paged():
		s.scan(e)
		n = s.count
	case !s.total:
		n = s.t.count(s.condition())
	}
	if n = max(n-s.offset, 0); s.limit >= 0 {
		n = min(n, s.limit)
	}
	return n
}

// slice returns the rows from lo up to hi, which may lie outside the result.
func (s *selection) slice(e *env, lo, hi int) (out [][]val) {
	lo, hi = max(lo, 0), min(hi, s.size(e))
	if lo >= hi {
		return nil
	}
	add := func(r *env) {
		s.p.spend(len(s.items) * valBytes)
		row := make([]val, len(s.items))
		for i, item := range s.items {
			row[i] = item(r)
		}
		out = append(out, row)
		e.sleep = max(e.sleep, r.sleep)
	}
	switch {
	case s.alone():
		add(e)
		return out
	case !s.paged():
		rows := s.scan(e)
		for _, r := range rows[min(s.offset+lo, len(rows)):min(s.offset+hi, len(rows))] {
			add(r)
		}
		return out
	case s.total:
		g := &env{grouped: true, count: s.t.count(s.condition())}
		if s.members {
			page, _, _ := s.t.page(s.condition(), 0, 0, scanRows)
			s.p.spend(len(page) * envBytes)
			g.group = envs(page)
		}
		add(g)
	default:
		page, _, _ := s.t.page(s.condition(), 0, s.offset+lo, hi-lo)
		for _, r := range envs(page) {
			add(r)
		}
	}
	e.sleep = max(e.sleep, s.cond.sleep)
	return out
}

// first returns up to two rows. Those of a relation are the same for every outer row, so
// they are read once.
func (s *selection) first(e *env) [][]val {
	if s.alone() {
		return s.slice(e, 0, 2)
	}
	if s.read == nil {
		s.read = append(s.slice(e, 0, 2), nil)
	}
	return s.read[:len(s.read)-1]
}

// value is the selection used as an expression.
func (s *selection) value(e *env) val {
	switch rows := s.first(e); len(rows) {
	case 0:
		return val{}
	case 1:
		v := rows[0][0]
		v.pos = 0 // a result column has a type
		return v
	}
	panic(errSeveralRows)
}

var errSeveralRows = sqlError{"more than one row returned by a subquery used as an expression", -1, ""}

func (s *selection) exists(e *env) val { return val{kind: valBool, b: len(s.first(e)) > 0} }

// has tells whether v is in the first column.
func (s *selection) has(v val, e *env, at int) val {
	if s.alone() {
		for _, row := range s.slice(e, 0, 1) {
			return compare("=", v, row[0], at)
		}
		return val{kind: valBool}
	}
	if s.set == nil {
		s.set = map[string]bool{}
		for _, row := range s.slice(e, 0, scanRows) {
			if row[0].known() {
				s.one, s.one.pos = row[0], 0
				s.set[row[0].text()] = true
			}
		}
	}
	if len(s.set) == 0 {
		return val{kind: valBool}
	}
	if is := compare("=", v, s.one, at); !is.known() {
		return is
	}
	return val{kind: valBool, b: s.set[v.text()]}
}

// column returns the values in the first column.
func (s *selection) column(e *env) []val {
	var out []val
	for _, row := range s.slice(e, 0, scanRows) {
		out = append(out, row[0])
	}
	return out
}

// fit gives a row added by UNION the types of the query's own columns.
func (s *selection) fit(row []val) []val {
	for i, v := range row {
		typ := columnTypes[sqlColumns[i]]
		switch {
		case !v.known():
		case v.pos > 0:
			row[i] = v.as(typ)
		case v.kind != valString, typ == typeUUID && v.typ != typeUUID, typ != typeUUID && !v.textual():
			panic(sqlError{"UNION types " + typ + " and " + v.typeName() + " cannot be matched", s.at[i], ""})
		}
	}
	return row
}

// aggregates are the functions that make one value of many rows.
var aggregates = list("array_agg,avg,count,json_agg,jsonb_agg,max,min,string_agg,sum")

// aggregate is a call of one.
type aggregate struct {
	name     string
	args     []expr // none for count(*)
	distinct bool
	order    []orderKey
	at       int
}

// over computes it for the group that e stands for.
func (a *aggregate) over(p *parser, e *env) val {
	number := func(n int) val { return val{kind: valNumber, n: float64(n), typ: "bigint"} }
	if a.args == nil {
		return number(e.count)
	}
	rows := e.group
	if len(a.order) > 0 {
		rows = slices.Clone(rows)
		inOrder(rows, a.order)
	}
	lists := a.name == "array_agg" || a.name == "json_agg" || a.name == "jsonb_agg" // they keep NULL
	seen := map[string]bool{}
	var vals []val
	for _, r := range rows {
		v := a.args[0](r)
		e.sleep = max(e.sleep, r.sleep)
		if v.kind == valOpaque || v.kind == valNull && !lists || a.distinct && seen[v.text()] {
			continue
		}
		if a.distinct {
			seen[v.text()] = true
		}
		vals = append(vals, v)
	}
	p.spend(len(vals) * valBytes)
	if a.distinct && a.order == nil { // PostgreSQL sorts them to find those that are equal
		slices.SortStableFunc(vals, rank)
	}
	switch {
	case a.name == "count" && a.distinct:
		return number(len(vals))
	case a.name == "count" && len(vals) == len(rows):
		return number(e.count)
	case a.name == "count":
		return number(e.count * len(vals) / len(rows))
	case len(vals) == 0:
		return val{}
	}
	switch a.name {
	case "max", "min":
		out := vals[0]
		for _, v := range vals[1:] {
			if n := rank(v, out); n > 0 && a.name == "max" || n < 0 && a.name == "min" {
				out = v
			}
		}
		return out
	case "sum", "avg":
		total := 0.0
		for _, v := range vals {
			if v.kind != valNumber {
				panic(errFunction(a.name, vals[:1], a.at))
			}
			total += v.n
		}
		if a.name == "avg" {
			total /= float64(len(vals))
			return val{kind: valNumber, wide: true, n: total, s: strconv.FormatFloat(total, 'f', 16, 64)}
		}
		if total *= float64(e.count) / float64(len(rows)); vals[0].wide {
			return val{kind: valNumber, wide: true, n: total, s: strconv.FormatFloat(total, 'f', 2, 64)}
		}
		return number(int(total))
	case "array_agg":
		return p.array(vals)
	case "json_agg", "jsonb_agg":
		v := p.array(vals)
		return p.json(v, a.name == "jsonb_agg")
	}
	if len(a.args) != 2 || !vals[0].textual() {
		for _, more := range a.args[1:] {
			vals = append(vals[:1:1], more(&env{}))
		}
		panic(errFunction(a.name, vals[:min(len(a.args), len(vals))], a.at))
	}
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = v.text()
	}
	return p.joined(parts, a.args[1](&env{}).text())
}

// joined is a text made of parts.
func (p *parser) joined(parts []string, by string) val {
	for _, s := range parts {
		p.spend(len(s) + len(by))
	}
	return str(strings.Join(parts, by))
}

// tuple is what a value holds besides its text if it is a whole row or an array.
type tuple struct {
	names []string // none for an array
	cells []val
}

// array makes an array of values.
func (p *parser) array(cells []val) val {
	typ := "text"
	if len(cells) > 0 {
		if cells[0].pos == 0 && cells[0].known() {
			typ = cells[0].typeName()
		}
	}
	return val{kind: valString, typ: typ + "[]", s: p.tupleText(cells, "{", "}"), tuple: &tuple{cells: cells}}
}

// tupleText is how PostgreSQL prints a row in parentheses, or an array in braces.
func (p *parser) tupleText(cells []val, open, end string) string {
	array := open == "{"
	parts := make([]string, len(cells))
	for i, c := range cells {
		s := c.output()
		switch {
		case !c.known():
			if array {
				s = "NULL"
			}
		case s == "" || strings.ContainsAny(s, open+end+",\"\\ \t\n\r\v\f") || array && strings.EqualFold(s, "null"):
			if array {
				s = strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
			} else {
				s = strings.NewReplacer(`\`, `\\`, `"`, `""`).Replace(s)
			}
			s = `"` + s + `"`
		}
		parts[i] = s
	}
	return open + p.joined(parts, ",").s + end
}

// json is v as to_json writes it, or as to_jsonb does.
func (p *parser) json(v val, binary bool) val {
	b := v.appendJSON(nil, binary)
	p.spend(len(b))
	return val{kind: valString, typ: map[bool]string{false: "json", true: "jsonb"}[binary], s: string(b)}
}

func (v val) appendJSON(b []byte, binary bool) []byte {
	comma, colon := ",", ":"
	if binary {
		comma, colon = ", ", ": "
	}
	switch {
	case !v.known():
		return append(b, "null"...)
	case v.tuple == nil && (v.kind != valString || strings.HasPrefix(v.typ, "json")):
		return append(b, v.text()...)
	case v.tuple == nil && v.temporal():
		return appendQuoted(b, strings.Replace(v.s, " ", "T", 1))
	case v.tuple == nil:
		return appendQuoted(b, v.text())
	case v.tuple.names == nil:
		// json_agg puts each row on a line of its own.
		if comma = ", "; !binary && len(v.tuple.cells) > 0 && v.tuple.cells[0].tuple != nil {
			comma = ", \n "
		}
		b = append(b, '[')
		for i, c := range v.tuple.cells {
			if i > 0 {
				b = append(b, comma...)
			}
			b = c.appendJSON(b, binary)
		}
		return append(b, ']')
	}
	order := make([]int, len(v.tuple.cells))
	for i := range order {
		order[i] = i
	}
	if binary { // jsonb sorts its keys, short ones first
		slices.SortFunc(order, func(i, j int) int {
			x, y := v.tuple.names[i], v.tuple.names[j]
			return cmp.Or(cmp.Compare(len(x), len(y)), strings.Compare(x, y))
		})
	}
	b = append(b, '{')
	for n, i := range order {
		if n > 0 {
			b = append(b, comma...)
		}
		b = append(appendQuoted(b, v.tuple.names[i]), colon...)
		b = v.tuple.cells[i].appendJSON(b, binary)
	}
	return append(b, '}')
}
