package world

import (
	"strconv"
	"time"
)

// scanRows is how many rows, from the newest on, a condition on their contents is tried
// on. More would let a stranger keep a processor busy with one request.
const scanRows = 1000

// table is the resource as the query of one request sees it. The API's database role
// may read this table and no other.
type table struct {
	w      *World
	sid    uint32
	now    time.Time
	status func(uint32) uint8
	size   uint32
	rows   []*record // the newest ones, once a condition has looked into them
}

func (w *World) table(sid uint32, now time.Time) *table {
	return &table{w: w, sid: sid, now: now, status: w.dealer(sid), size: w.total(sid)}
}

func (t *table) row(i uint32) *record {
	if i < uint32(len(t.rows)) {
		return t.rows[i]
	}
	r := t.w.record(t.sid, i, t.status(i), t.now)
	return &r
}

// load reads the newest rows, which several parts of a query may look into.
func (t *table) load() {
	if t.rows == nil {
		rows := make([]*record, min(t.size, scanRows))
		for i := range rows {
			rows[i] = t.row(uint32(i))
		}
		t.rows = rows
	}
}

// condition is a WHERE clause over the table, and an ORDER BY clause if there is one.
type condition struct {
	where expr
	order []orderKey
	match match   // statuses it selects, if that is all it asks for
	byRow bool    // it asks for more
	sleep float64 // longest pg_sleep of any evaluation
}

type orderKey struct {
	of      expr
	desc    bool
	nulls   string // "first" or "last" if the query says so
	natural bool   // the order that rows are in anyway
}

// judge evaluates where once for each status a row can have. That settles most probes
// without reading a row.
func judge(where expr, order []orderKey) *condition {
	if len(order) > 0 && order[0].natural {
		order = nil
	}
	c := &condition{where: where, order: order}
	for i, status := range statusNames {
		e := env{status: status}
		if truth(where(&e), "WHERE", -1).b {
			c.match |= 1 << i
		}
		c.sleep = max(c.sleep, e.sleep)
		c.byRow = c.byRow || e.blind
	}
	return c
}

func (c *condition) selects(t *table, i uint32) bool {
	if !c.byRow {
		return c.match.has(t.status(i))
	}
	r := t.row(i)
	e := env{status: r.status, row: r}
	ok := truth(c.where(&e), "WHERE", -1).b
	c.sleep = max(c.sleep, e.sleep)
	return ok
}

// count returns the number of rows c selects. If it asks for more than the status, that
// is exact for up to pageMax rows and extrapolated from the newest ones otherwise.
func (t *table) count(c *condition) int {
	if !c.byRow {
		return int(t.w.count(t.sid, c.match))
	}
	t.load()
	n, hits := min(t.size, scanRows), uint32(0)
	for i := range n {
		if c.selects(t, i) {
			hits++
		}
	}
	if hits > pageMax {
		return int(uint64(hits) * uint64(t.size) / uint64(n))
	}
	return int(hits) // and page finds no others
}

// page skips the given number of rows that c selects, from row index from on, and
// returns the next limit ones. more tells whether another follows, and next where.
func (t *table) page(c *condition, from uint32, skip, limit int) (rows []*record, next uint32, more bool) {
	end := t.size
	if len(c.order) > 0 {
		rows = t.sorted(c)
		lo := min(int(from)+skip, len(rows))
		hi := min(lo+limit, len(rows))
		return rows[lo:hi], uint32(hi), hi < len(rows)
	}
	if c.byRow {
		if end = min(end, scanRows); t.count(c) > pageMax {
			end = min(t.size, from+scanRows)
		}
	} else if c.match == 0 {
		return nil, 0, false
	}
	for i := from; i < end; i++ {
		switch {
		case !c.selects(t, i):
		case skip > 0:
			skip--
		case len(rows) == limit:
			return rows, i, true
		default:
			rows = append(rows, t.row(i))
		}
	}
	return rows, 0, false
}

// sorted returns those of the newest rows that c selects, in its order.
func (t *table) sorted(c *condition) []*record {
	var rows []*record
	t.load()
	for i := range min(t.size, scanRows) {
		if c.selects(t, i) {
			rows = append(rows, t.row(i))
		}
	}
	hits := envs(rows)
	inOrder(hits, c.order)
	for i, h := range hits {
		rows[i] = h.row
	}
	return rows
}

const (
	typeUUID  = "uuid"
	typeStamp = "timestamp without time zone"
)

// tableColumns are the columns of the table as the SQL dump declares them.
var tableColumns = []struct {
	name, typ string
	short     string // name of the type in pg_type
	null      bool
	fallback  string // DEFAULT
	length    int
}{
	{"id", typeUUID, "uuid", false, "", 0},
	{"name", "text", "text", false, "", 0},
	{"email", "text", "text", false, "", 0},
	{"phone", "text", "text", true, "", 0},
	{"country", "character", "bpchar", false, "", 2},
	{"city", "text", "text", true, "", 0},
	{"status", "character varying", "varchar", false, "'pending'::character varying", 16},
	{"tier", "character varying", "varchar", false, "", 16},
	{"lifetime_value", "numeric", "numeric", false, "0", 0},
	{"currency", "character", "bpchar", false, "", 3},
	{"last_login_at", typeStamp, "timestamp", true, "", 0},
	{"created_at", typeStamp, "timestamp", false, "now()", 0},
	{"deleted_at", typeStamp, "timestamp", true, "", 0},
	{"notes", "text", "text", true, "", 0},
}

var (
	columnNames []string
	columnTypes = map[string]string{}
)

func init() {
	for _, c := range tableColumns {
		columnNames = append(columnNames, c.name)
		columnTypes[c.name] = c.typ
	}
}

// column returns the row's value in a column. Without a row it is opaque, and the
// environment notes that one is needed.
func (e *env) column(name string) val {
	r := e.row
	if r == nil {
		e.blind = true
		return val{kind: valOpaque, typ: columnTypes[name]}
	}
	v := val{kind: valString, typ: columnTypes[name]}
	switch name {
	case "id":
		v.s = r.id
	case "name":
		v.s = r.name
	case "email":
		v.s = r.email
	case "phone":
		v.s = r.phone
	case "country":
		v.s = r.country
	case "city":
		v.s = r.city
	case "tier":
		v.s = r.tier
	case "currency":
		v.s = r.currency
	case "created_at":
		v.s = r.created.UTC().Format(time.DateTime)
	case "last_login_at":
		if r.login.IsZero() {
			return val{}
		}
		v.s = r.login.UTC().Format(time.DateTime)
	case "notes":
		if r.notes == "" {
			return val{}
		}
		v.s = r.notes
	case "lifetime_value":
		n, _ := strconv.ParseFloat(r.value, 64)
		return val{kind: valNumber, n: n, wide: true, s: strconv.FormatFloat(n, 'f', 2, 64)}
	}
	return v
}

// The other tables of the database and their columns. The role may not read them.
var otherTables = map[string][]string{
	"api_clients":          list("client_id,client_secret,role,token_url,created_at,last_used_at"),
	"users":                list("id,name,email,role,password_hash,last_login_at,created_at"),
	"exports":              list("id,client_id,resource,archive,status,sealed_key,created_at,finished_at"),
	"audit_events":         list("id,user_id,action,subject,created_at"),
	"schema_migrations":    list("version"),
	"ar_internal_metadata": list("key,value,created_at,updated_at"),
}

// similar is the hint PostgreSQL adds to an unknown column: the closest names, if one or
// two are at most three edits away and share at least half their letters with it.
func similar(name, relation string, columns []string) string {
	best, found := 4, []string(nil)
	for _, column := range columns {
		switch d := edits(name, column); {
		case d > len(name)/2 || d > best || d > 3:
		case d < best:
			best, found = d, []string{column}
		default:
			found = append(found, column)
		}
	}
	quote := func(i int) string { return `the column "` + relation + "." + found[i] + `"` }
	switch len(found) {
	case 1:
		return "Perhaps you meant to reference " + quote(0) + "."
	case 2:
		return "Perhaps you meant to reference " + quote(0) + " or " + quote(1) + "."
	}
	return ""
}

// edits returns the Levenshtein distance of two short names.
func edits(a, b string) int {
	row := make([]int, len(b)+1)
	for j := range row {
		row[j] = j
	}
	for i := range len(a) {
		diagonal := row[0]
		row[0] = i + 1
		for j := range len(b) {
			d := diagonal
			if a[i] != b[j] {
				d = 1 + min(diagonal, row[j], row[j+1])
			}
			diagonal, row[j+1] = row[j+1], d
		}
	}
	return row[len(b)]
}
