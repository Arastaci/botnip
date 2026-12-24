package world

import (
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
// opening quote is parsed and the condition is evaluated once for each status a row can
// have. That is enough to answer boolean, error, time and UNION probes the way a real
// injection would.

const sqlTail = "' ORDER BY created_at DESC"

var (
	sqlColumns = list("id,name,email,country,city,status,tier")
	// The rest of the table, as the SQL dump shows it.
	sqlHidden = list("phone,lifetime_value,currency,last_login_at,created_at,deleted_at,notes")
	// Tables that exist, but that the API's database role may not read.
	sqlTables = list("api_clients,users,exports,audit_events,schema_migrations,ar_internal_metadata")
)

const (
	maxSQL   = 8 << 10 // longest parameter that is parsed
	maxDepth = 100     // deepest nesting
	maxSleep = 5       // seconds until the statement timeout
)

// sqlResult is what the query would do.
type sqlResult struct {
	rows          match
	limit, offset int   // of an injected LIMIT; limit is -1 without one
	union         []val // one row added by UNION SELECT
	sleep         time.Duration
	err           string // PostgreSQL's error as the Ruby driver words it
}

// filter runs the query with raw as the status parameter.
func (w *World) filter(raw string) (res sqlResult) {
	if !strings.Contains(raw, "'") {
		return sqlResult{rows: matchStatus(raw), limit: -1}
	}
	head := "SELECT " + strings.Join(sqlColumns, ", ") + " FROM " + w.noun + " WHERE deleted_at IS NULL AND status = "
	p := &parser{w: w, q: head + "'" + raw + sqlTail, limit: -1}
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(sqlError)
			if !ok {
				panic(r)
			}
			res = sqlResult{err: p.describe(e)}
		}
	}()
	if len(raw) > maxSQL {
		panic(errTooDeep)
	}
	p.lex(len(head))
	cond := p.statement()

	slept := 0.0
	for i, status := range statusNames {
		e := env{status: status}
		if truth(cond(&e), "WHERE", -1).b && !p.intersect {
			res.rows |= 1 << i
		}
		slept = max(slept, e.sleep)
	}
	e := env{}
	for _, item := range p.union {
		res.union = append(res.union, item(&e))
	}
	res.limit, res.offset = p.limit, p.offset
	slept = max(slept, e.sleep)
	res.sleep = time.Duration(min(slept, maxSleep) * float64(time.Second))
	if slept > maxSleep {
		res = sqlResult{sleep: res.sleep, err: p.describe(errTimeout)}
	}
	return res
}

// sqlError aborts parsing or evaluation. pos is its place in the query, or -1.
type sqlError struct {
	class, text string
	pos         int
	hint        string
}

var (
	errTooDeep = sqlError{"StatementTooComplex", "stack depth limit exceeded", -1, ""}
	errTimeout = sqlError{"QueryCanceled", "canceling statement due to statement timeout", -1, ""}
)

const hintCasts = "You might need to add explicit type casts."

func errOperator(l, op, r string, pos int) sqlError {
	return sqlError{"UndefinedFunction", "operator does not exist: " + l + " " + op + " " + r, pos,
		"No operator matches the given name and argument types. " + hintCasts}
}

func errFunction(name string, args []val, pos int) sqlError {
	types := make([]string, len(args))
	for i, a := range args {
		types[i] = a.typeName()
	}
	return sqlError{"UndefinedFunction", "function " + name + "(" + strings.Join(types, ", ") + ") does not exist", pos,
		"No function matches the given name and argument types. " + hintCasts}
}

func errGrouping(table string) sqlError {
	return sqlError{"GroupingError", `column "` + table + `.id" must appear in the GROUP BY clause or be used in an aggregate function`, len("SELECT "), ""}
}

// describe words e like the pg gem, with libpq's excerpt of the query.
func (p *parser) describe(e sqlError) string {
	msg := "PG::" + e.class + ": ERROR:  " + e.text + "\n"
	if e.pos >= 0 {
		msg += p.excerpt(e.pos)
	}
	if e.hint != "" {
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
