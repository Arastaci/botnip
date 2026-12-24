package world

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Arastaci/botnip/internal/mark"
)

// record is one row of the resource. Contact details are always masked: bait must
// not invent a real person's address or number.
type record struct {
	id, name, email, phone, country, city string
	status, tier, currency, notes         string
	value                                 string // decimal number
	created, login                        time.Time
}

// Row indexes: below total the live rows, newest first; archive rows and staff have
// their own ranges so that no two things share an ID.
const (
	archiveBase  = 1 << 24 // | g<<16 | row
	staffBase    = 2 << 24 // | n
	archiveRows  = 200
	archiveCount = 7 // generations 0 to 6
)

func archiveIndex(g, row uint32) uint32 { return archiveBase | g<<16 | row }

// total is the number of live rows a session sees. Two sessions see different people,
// so they must not see the same number of them.
func (w *World) total(sid uint32) uint32 {
	return w.rows + uint32(w.stream(domainTotal, sid, 0).n(int(w.rows/8)))
}

// exists reports whether i is the index of a live or archived row.
func (w *World) exists(sid, i uint32) bool {
	if i>>24 == archiveBase>>24 {
		return i>>16&0xff < archiveCount && i&0xffff < archiveRows
	}
	return i < w.total(sid)
}

// window is the period row i was created in, as its end, its length per row and the
// row's distance from that end.
func (w *World) window(sid, i uint32, now time.Time) (end time.Time, step, row int64) {
	end = monthStart(now)
	if i>>24 != archiveBase>>24 {
		return end, int64(end.Sub(end.AddDate(-3, 0, 0)).Seconds()) / int64(w.total(sid)), int64(i)
	}
	year := w.baseYear - int(i>>16&0xff)
	start := time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC)
	if next := start.AddDate(1, 0, 0); next.Before(end) {
		end = next
	}
	return end, int64(end.Sub(start).Seconds()) / archiveRows, int64(i & 0xffff)
}

var noteForms = []string{
	"Prefers contact by phone after %d:00", "Invoice %d reissued with corrected address", "Refund for order %d approved",
	"Asked for data export, ticket %d", "Chargeback on order %d resolved in our favour", "Moved to annual billing, ref %d",
	"Duplicate of account %d, merge pending", "VAT number rejected twice, ticket %d", "Discount %d%% agreed until renewal",
	"Delivery address changed on order %d", "Called about late parcel, order %d", "Payment plan agreed, %d instalments",
}

// record derives row i. It is a pure function of the session, the index and the month.
func (w *World) record(sid, i uint32, now time.Time) record {
	st := w.stream(domainRecord, sid, i)
	loc := w.home
	if !st.pct(38) {
		loc = &locales[st.n(len(locales))]
	}
	first, last := st.pick(loc.first), st.pick(loc.last)

	// How names look once thousands of people have typed them in.
	surname := last
	if st.pct(12) {
		if other := st.pick(loc.last); other != last {
			surname += loc.join + other
		}
	}
	name := first + " " + surname
	if st.pct(6) {
		initial, _ := utf8.DecodeRuneInString(st.pick(loc.first))
		name = first + " " + string(initial) + ". " + surname
	}
	switch n := st.n(100); {
	case n < 10:
		name = strings.ToLower(name)
	case n < 14:
		name = strings.ToUpper(name)
	}

	end, step, row := w.window(sid, i, now)
	r := record{
		id:       w.Keys.UUID(mark.Mark{SID: sid, Val: i, Kind: mark.Record}),
		name:     name,
		email:    maskedMail(st, first, last, st.pick(loc.mails)),
		phone:    loc.dial + "*******" + st.chars(3, digits),
		country:  loc.country,
		city:     st.pick(loc.city),
		status:   statusNames[w.statuses(sid, i/blockRows)[i%blockRows]],
		tier:     w.tiers[0],
		currency: loc.currency,
		value:    "0",
		// Inside its own slot of the window, so order by index is order by date.
		created: end.Add(-time.Duration(row*step+int64(st.n(int(step)))+1) * time.Second),
	}
	switch n := st.n(100); {
	case n < 7:
		r.tier = w.tiers[2]
	case n < 30:
		r.tier = w.tiers[1]
	}
	if !st.pct(22) {
		z := math.Sqrt(-2*math.Log(st.unit())) * math.Cos(2*math.Pi*st.unit())
		r.value = strconv.FormatFloat(math.Exp(4.6+1.1*z), 'f', 2, 64)
	}
	if !st.pct(9) {
		u := st.unit()
		if r.status == "active" {
			u = 1 - u*u*u // active people came back recently
		}
		r.login = r.created.Add(time.Duration(float64(end.Sub(r.created)) * u)).Truncate(time.Second)
	}
	if st.pct(6) {
		form := st.pick(noteForms)
		n := 10_000 + st.n(80_000)
		switch {
		case strings.Contains(form, ":00"):
			n = 9 + st.n(9)
		case strings.Contains(form, "%%"):
			n = 5 * (1 + st.n(5))
		case strings.Contains(form, "instalments"):
			n = 3 * (1 + st.n(4))
		}
		r.notes = fmt.Sprintf(form, n)
	}
	return r
}

// maskedMail shows the first and last character of a plausible local part.
func maskedMail(st *stream, first, last, host string) string {
	first, last = ascii.Replace(strings.ToLower(first)), ascii.Replace(strings.ToLower(last))
	head, tail := first, last
	switch st.n(5) {
	case 0:
		head, tail = last, first
	case 1:
		tail = st.chars(1, digits)
	}
	return head[:1] + "***" + tail[len(tail)-1:] + "@" + host
}

var (
	statusNames = [...]string{"active", "paused", "closed", "pending"}
	statusShare = [...]uint32{78, 9, 11, 2}
)

const blockRows = 100

// statuses deals the statuses of one block of 100 rows. Every block holds the exact
// shares, so a total needs no walk over the table.
func (w *World) statuses(sid, block uint32) *[blockRows]uint8 {
	var out [blockRows]uint8
	i := 0
	for status, n := range statusShare {
		for range n {
			out[i] = uint8(status)
			i++
		}
	}
	st := w.stream(domainStatus, sid, block)
	for i := blockRows - 1; i > 0; i-- {
		j := st.n(i + 1)
		out[i], out[j] = out[j], out[i]
	}
	return &out
}

// match is the set of statuses selected, one bit each.
type match uint8

const matchAll match = 1<<len(statusNames) - 1

func (m match) has(status uint8) bool { return m>>status&1 == 1 }

func matchStatus(name string) match {
	for i, s := range statusNames {
		if s == name {
			return 1 << i
		}
	}
	return 0
}

// count returns the number of live rows m selects.
func (w *World) count(sid uint32, m match) (n uint32) {
	total := w.total(sid)
	blocks := total / blockRows
	for s, share := range statusShare {
		if m.has(uint8(s)) {
			n += blocks * share
		}
	}
	for _, s := range w.statuses(sid, blocks)[:total%blockRows] {
		if m.has(s) {
			n++
		}
	}
	return n
}

// list returns up to limit rows selected by m, starting at row index from, and the
// index to continue at, or 0 when there are no more.
func (w *World) list(sid uint32, m match, from uint32, limit int, now time.Time) (rows []record, next uint32) {
	if m == 0 {
		return nil, 0
	}
	var block *[blockRows]uint8
	for i, total := from, w.total(sid); i < total; i++ {
		if m != matchAll {
			if block == nil || i%blockRows == 0 {
				block = w.statuses(sid, i/blockRows)
			}
			if !m.has(block[i%blockRows]) {
				continue
			}
		}
		if len(rows) == limit {
			return rows, i
		}
		rows = append(rows, w.record(sid, i, now))
	}
	return rows, 0
}

// staff is one back-office user. Passwords are bcrypt hashes of nothing.
type staff struct {
	id, name, email, role, hash string
	login                       time.Time
}

func (w *World) staff(sid, n uint32, now time.Time) staff {
	st := w.stream(domainStaff, sid, n)
	first, last := st.pick(w.home.first), st.pick(w.home.last)
	role := w.low
	if n == 0 || st.pct(15) {
		role = w.high
	}
	m := mark.Mark{SID: sid, Val: staffBase | n, Kind: mark.Record}
	return staff{
		id:    w.Keys.UUID(m),
		name:  first + " " + last,
		email: ascii.Replace(strings.ToLower(first))[:1] + "." + ascii.Replace(strings.ToLower(last)) + "@" + w.Slug + ".internal",
		role:  role,
		hash:  w.Keys.BcryptHash(m),
		login: now.UTC().Truncate(24 * time.Hour).Add(-time.Duration(st.n(9*24*3600)) * time.Second),
	}
}
