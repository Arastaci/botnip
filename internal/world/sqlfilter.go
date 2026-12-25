package world

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// The list endpoint behaves as if it pasted its status parameter into
//
//	SELECT id, name, email, country, city, status, tier FROM customers
//	WHERE deleted_at IS NULL AND status = '…' ORDER BY created_at DESC
//
// on PostgreSQL and paged the result itself: a LIMIT in the query would have to vanish
// when an injected comment cuts it off. There is no database: the text after the
// opening quote is parsed, and the condition is evaluated once for each status a row can
// have, or for the newest rows if it asks for other columns. That is enough to answer
// boolean, error, time and UNION probes the way a real injection would.

const sqlTail = "' ORDER BY created_at DESC"

var sqlColumns = list("id,name,email,country,city,status,tier")

const (
	maxSQL     = 8 << 10 // longest parameter that is parsed
	maxDepth   = 100     // deepest nesting
	maxSleep   = 5       // seconds until the statement timeout
	maxWaiting = 16      // queries that may wait to read rows; more time out at once
)

// sqlResult is one page of what the query returns.
type sqlResult struct {
	union [][]val // rows added by UNION SELECT; they come first
	rows  []*record
	next  uint32 // row index the next page starts at
	more  bool   // there is a next page
	total int    // rows on all pages
	sleep time.Duration
	err   string // PostgreSQL's error as the Ruby driver words it
}

// filter runs the query with raw as the status parameter, until ctx ends. The page
// starts at row index from and has up to limit rows.
func (t *table) filter(ctx context.Context, raw string, from uint32, limit int) (res sqlResult) {
	w := t.w
	if !strings.Contains(raw, "'") {
		return t.all(matchStatus(raw), from, limit)
	}
	head := "SELECT " + strings.Join(sqlColumns, ", ") + " FROM " + w.noun + " WHERE deleted_at IS NULL AND status = "
	p := &parser{w: w, t: t, ctx: ctx, q: head + "'" + raw + sqlTail, limit: -1}
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(sqlError)
			if !ok {
				panic(r)
			}
			res = sqlResult{err: p.describe(e)}
			if e == errTimeout {
				res.sleep = maxSleep * time.Second
			}
		}
	}()
	if len(raw) > maxSQL {
		panic(errTooDeep)
	}
	p.lex(len(head))
	where := p.statement()
	// Reading rows takes a few milliseconds. One query at a time does it, so that a flood
	// of them cannot keep more than one processor busy, nor fill the memory waiting.
	if waited, ok := w.scan(ctx); !ok {
		return sqlResult{sleep: maxSleep*time.Second - waited, err: p.describe(errTimeout)}
	}
	defer func() { <-w.scanning }()
	c := judge(where, p.order)

	// The result is what UNION adds and then the table's rows. An injected LIMIT cuts a
	// piece out of that before the application takes its page.
	slept, added := 0.0, 0
	sizes := make([]int, len(p.unions))
	for i, s := range p.unions {
		var e env
		for _, row := range s.slice(&e, 0, 1) {
			s.fit(row) // PostgreSQL checks the types whatever the LIMIT
		}
		slept = max(slept, e.sleep)
		sizes[i] = s.size(&env{})
		added += sizes[i]
	}
	if p.behind != nil {
		panic(*p.behind)
	}
	lo, hi := p.offset, added+t.count(c)
	if p.limit >= 0 {
		hi = min(hi, lo+p.limit)
	}
	lo = min(lo, hi)
	res.total = hi - lo
	end := min(lo+limit, hi)
	if from > 0 { // the page follows another, so what UNION added is behind it
		lo, end, added = 0, limit, 0
	} else {
		at := 0
		for i, s := range p.unions {
			var e env
			for _, row := range s.slice(&e, lo-at, end-at) {
				res.union = append(res.union, s.fit(row))
			}
			slept = max(slept, e.sleep)
			at += sizes[i]
		}
	}
	res.rows, res.next, res.more = t.page(c, from, max(lo-added, 0), max(end-max(lo, added), 0))
	if p.limit >= 0 || p.offset > 0 {
		res.more = false
	}
	slept = max(slept, c.sleep)
	res.sleep = time.Duration(min(slept, maxSleep) * float64(time.Second))
	if slept > maxSleep {
		return sqlResult{sleep: res.sleep, err: p.describe(errTimeout)}
	}
	return res
}

// scan waits for the turn to read rows, and reports how long it waited. It gives up
// when ctx ends, at the statement timeout, or at once if too many wait already.
func (w *World) scan(ctx context.Context) (waited time.Duration, ok bool) {
	select {
	case w.scanning <- struct{}{}:
		return 0, true
	default:
	}
	if w.waiting.Add(1) > maxWaiting {
		w.waiting.Add(-1)
		return 0, false
	}
	defer w.waiting.Add(-1)
	start := time.Now()
	timeout := time.NewTimer(maxSleep * time.Second)
	defer timeout.Stop()
	select {
	case w.scanning <- struct{}{}:
		return time.Since(start), true
	case <-timeout.C:
	case <-ctx.Done():
	}
	return time.Since(start), false
}

// all returns a page of the rows with the given statuses.
func (t *table) all(m match, from uint32, limit int) (res sqlResult) {
	c := condition{match: m}
	res.rows, res.next, res.more = t.page(&c, from, 0, limit)
	res.total = t.count(&c)
	return res
}

// sqlError aborts parsing or evaluation. pos is its place in the query, or -1.
type sqlError struct {
	text string
	pos  int
	hint string
}

var (
	errTooDeep = sqlError{"stack depth limit exceeded", -1, ""}
	errTimeout = sqlError{"canceling statement due to statement timeout", -1, ""}
)

const hintCasts = "You might need to add explicit type casts."

func errOperator(l, op, r string, pos int) sqlError {
	return sqlError{"operator does not exist: " + l + " " + op + " " + r, pos,
		"No operator matches the given name and argument types. " + hintCasts}
}

func errFunction(name string, args []val, pos int) sqlError {
	types := make([]string, len(args))
	for i, a := range args {
		types[i] = a.typeName()
	}
	return sqlError{"function " + name + "(" + strings.Join(types, ", ") + ") does not exist", pos,
		"No function matches the given name and argument types. " + hintCasts}
}

func errGrouping(table string) sqlError {
	return sqlError{`column "` + table + `.id" must appear in the GROUP BY clause or be used in an aggregate function`, len("SELECT "), ""}
}

// describe words e like PostgreSQL's client library, with its excerpt of the query.
func (p *parser) describe(e sqlError) string {
	msg := "ERROR:  " + e.text + "\n"
	if e.pos >= 0 {
		msg += p.excerpt(e.pos)
	}
	switch {
	case strings.HasPrefix(e.hint, "DETAIL:"):
		msg += e.hint + "\n"
	case e.hint != "":
		msg += "HINT:  " + e.hint + "\n"
	}
	return msg
}

// excerpt shows the line pos is on, cut to 60 characters, with a caret below pos.
func (p *parser) excerpt(pos int) string {
	const width, right = 60, 10
	start, end := strings.LastIndexByte(p.q[:pos], '\n')+1, len(p.q)
	if nl := strings.IndexByte(p.q[pos:], '\n'); nl >= 0 {
		end = pos + nl
	}
	line := fmt.Sprintf("LINE %d: ", 1+strings.Count(p.q[:start], "\n"))
	before, after := "", ""
	if end-start > width {
		if start+width >= pos+right {
			end, after = start+width, "..."
		} else {
			if pos+right < end {
				end, after = pos+right, "..."
			}
			if end-start > width {
				start, before = end-width, "..."
			}
		}
	}
	caret := strings.Repeat(" ", utf8.RuneCountInString(line+before+p.q[start:pos])) + "^"
	return line + before + p.q[start:end] + after + "\n" + caret + "\n"
}
