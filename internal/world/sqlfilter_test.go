package world

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// sqlTable is a table small enough to be read whole, always the same.
func sqlTable(t testing.TB) *table {
	w, err := New([]byte(strings.Repeat("k", 32)), "", "https://example.com")
	if err != nil {
		t.Fatal(err)
	}
	w.noun, w.postgres, w.rows = "customers", "17.2", 800
	return w.table(1, time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
}

// testdata/postgres.jsonl holds what PostgreSQL 18.4 answered to the emulated query over
// the rows of sqlTable, in the words of the Ruby driver.
func TestFilterAnswersLikePostgres(t *testing.T) {
	f, err := os.Open("testdata/postgres.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	table := sqlTable(t)
	lines := bufio.NewScanner(f)
	for n := 1; lines.Scan(); n++ {
		var want struct {
			Status, Error string
			Total         int
			IDs           []string    // of the first three rows, without a UNION
			Union         [][]*string // all rows of a UNION, sorted, if they are few
		}
		if err := json.Unmarshal(lines.Bytes(), &want); err != nil {
			t.Fatalf("line %d: %v", n, err)
		}
		got := table.filter(t.Context(), want.Status, 0, pageMax)
		if strings.TrimRight(got.err, "\n ") != want.Error || got.total != want.Total {
			t.Errorf("%s\n got %d rows, error %q\nwant %d rows, error %q", want.Status, got.total, got.err, want.Total, want.Error)
			continue
		}
		var ids []string
		for _, r := range got.rows[:min(len(got.rows), 3)] {
			ids = append(ids, r.id)
		}
		if want.IDs != nil && !slices.Equal(ids, want.IDs) {
			t.Errorf("%s\n got rows %q\nwant rows %q", want.Status, ids, want.IDs)
		}
		if want.Union != nil {
			if g, w := lined(got), linedWant(want.Union); !slices.Equal(g, w) {
				t.Errorf("%s\n got %q\nwant %q", want.Status, g, w)
			}
		}
	}
}

// lined writes each row of a result as one string, sorted.
func lined(res sqlResult) (out []string) {
	for _, row := range res.union {
		var cells []string
		for _, v := range row {
			if v.known() {
				cells = append(cells, v.text())
			} else {
				cells = append(cells, "NULL")
			}
		}
		out = append(out, strings.Join(cells, "|"))
	}
	for _, r := range res.rows {
		out = append(out, strings.Join([]string{r.id, r.name, r.email, r.country, r.city, r.status, r.tier}, "|"))
	}
	slices.Sort(out)
	return out
}

func linedWant(rows [][]*string) (out []string) {
	for _, row := range rows {
		var cells []string
		for _, s := range row {
			if s == nil {
				cells = append(cells, "NULL")
			} else {
				cells = append(cells, *s)
			}
		}
		out = append(out, strings.Join(cells, "|"))
	}
	slices.Sort(out)
	return out
}

// Where the emulation knows more or less than a server would.
func TestFilterOwnRules(t *testing.T) {
	table := sqlTable(t)
	for status, want := range map[string]string{
		"' AND 1=CAST((SELECT version()) AS INT)--":        `invalid input syntax for type integer: "PostgreSQL 17.2 (Debian 17.2-1.pgdg120+1) on x86_64-pc-linux-gnu`,
		"active' AND " + strings.Repeat("(", 2000) + "1":   "ERROR:  stack depth limit exceeded",
		"'" + strings.Repeat("x", maxSQL):                  "stack depth limit exceeded",
		"active' AND query_to_xml('x',true,true,'')='x'--": "permission denied for function query_to_xml",
		"active' AND no_such_function(name)='x'--":         "function no_such_function(text) does not exist",
	} {
		if res := table.filter(t.Context(), status, 0, 25); !strings.Contains(res.err, want) {
			t.Errorf("%.80q: got %q, want %q", status, res.err, want)
		}
	}
	long := table.filter(t.Context(), "active' AND "+strings.Repeat("a", 500)+"=1 '", 0, 25).err
	if _, near, _ := strings.Cut(long, `near "`); strings.Index(near, "\"\nLINE") > 60 {
		t.Errorf("an error echoes more than 60 characters: %q", long)
	}
}

// A big table is only read in part. Totals are then extrapolated, but pages must follow
// one another without a gap or a repeated row, and agree with the condition.
func TestFilterOnABigTable(t *testing.T) {
	w := newWorld(t, "https://shop.example.com")
	table := w.table(7, time.Now())
	seen := map[string]bool{}
	first := table.filter(t.Context(), "x' OR country IS NOT NULL AND tier='"+w.tiers[0], 0, 40)
	for page, n := first, 0; n < 60; n++ {
		if page.err != "" || len(page.rows) != 40 || !page.more {
			t.Fatalf("page %d: %d rows, more %v, error %q", n, len(page.rows), page.more, page.err)
		}
		for _, r := range page.rows {
			if seen[r.id] || r.tier != w.tiers[0] {
				t.Fatalf("page %d repeats a row or shows a wrong one: %+v", n, r)
			}
			seen[r.id] = true
		}
		page = table.filter(t.Context(), "x' OR country IS NOT NULL AND tier='"+w.tiers[0], page.next, 40)
	}
	if share := float64(first.total) / float64(table.size); share < 0.6 || share > 0.8 {
		t.Errorf("%d of %d rows have the first tier", first.total, table.size)
	}
	row := table.row(3)
	one := table.filter(t.Context(), "x' OR name='"+strings.ReplaceAll(row.name, "'", "''")+"' AND email='"+row.email+"'--", 0, 40)
	if one.total != len(one.rows) || one.total == 0 || one.more {
		t.Errorf("a row on screen is not found: %d rows, total %d, more %v", len(one.rows), one.total, one.more)
	}
	if all := table.filter(t.Context(), "x' OR 1=1--", 0, 1); all.total != int(table.size) {
		t.Errorf("a tautology selects %d of %d rows", all.total, table.size)
	}
	if n := table.filter(t.Context(), "x' UNION SELECT NULL,count(*)::text,NULL,NULL,NULL,NULL,NULL FROM "+w.noun+"--", 0, 1); n.union[0][1].text() != strconv.Itoa(int(table.size)) {
		t.Errorf("count(*) says %s of %d", n.union[0][1].text(), table.size)
	}
}

// Timings agree with PostgreSQL 18.4, except that a sleep per row counts once.
func TestFilterSleeps(t *testing.T) {
	table := sqlTable(t)
	for status, want := range map[string]time.Duration{
		"active'||pg_sleep(2)--":                                                                                        2 * time.Second,
		"x' AND 1=(SELECT 1 FROM pg_sleep(3))--":                                                                        3 * time.Second, // although no row matches
		"active' AND (SELECT pg_sleep(5)) IS NOT NULL--":                                                                5 * time.Second,
		"active' AND pg_sleep(1.5) IS NULL--":                                                                           1500 * time.Millisecond,
		"active' AND 1=(SELECT 1 FROM pg_sleep(3)) AND 1=2--":                                                           0, // folded to false first
		"x' AND 3522=(CASE WHEN (1=1) THEN (SELECT 3522 FROM PG_SLEEP(4)) ELSE 3522 END)-- -":                           4 * time.Second,
		"x' AND 3522=(CASE WHEN (1=2) THEN (SELECT 3522 FROM PG_SLEEP(4)) ELSE 3522 END)-- -":                           0,
		"active' AND pg_sleep(-5) IS NULL--":                                                                            0,
		"x' UNION SELECT NULL,pg_sleep(2)::text,NULL,NULL,NULL,NULL,NULL--":                                             2 * time.Second,
		"x' UNION SELECT NULL,'a',NULL,NULL,NULL,NULL,NULL FROM pg_sleep(3)--":                                          3 * time.Second,
		"active' AND (SELECT CASE WHEN country='ZZ' THEN pg_sleep(3) END) IS NULL--":                                    0,
		"active' AND (SELECT CASE WHEN country='PL' THEN pg_sleep(3) END) IS NULL--":                                    3 * time.Second,
		"active' AND (SELECT CASE WHEN (SELECT email FROM customers LIMIT 1) LIKE 'r%' THEN pg_sleep(2) END) IS NULL--": 2 * time.Second,
		"active": 0,
	} {
		if res := table.filter(t.Context(), status, 0, 25); res.sleep != want || res.err != "" {
			t.Errorf("%q sleeps %v, want %v; error %q", status, res.sleep, want, res.err)
		}
	}
	res := table.filter(t.Context(), "active' AND (SELECT pg_sleep(60)) IS NOT NULL--", 0, 25)
	if res.sleep != 5*time.Second || res.err != "ERROR:  canceling statement due to statement timeout\n" {
		t.Errorf("a long sleep takes %v and answers %q", res.sleep, res.err)
	}
}

// Whatever a stranger sends, one request must stay cheap.
func TestFilterIsBounded(t *testing.T) {
	table := newWorld(t, "https://shop.example.com").table(1, time.Now())
	noun := table.w.noun
	start := time.Now()
	for _, status := range []string{
		"x' OR name LIKE '%a%' OFFSET 1000000--",
		"active' OFFSET 1000000--",
		"x' UNION SELECT NULL,name,NULL,NULL,NULL,NULL,NULL FROM " + noun + " OFFSET 900000--",
		"x' OR " + strings.Repeat("(SELECT count(*) FROM "+noun+" WHERE name LIKE '%a%')>1 AND ", 90) + "1=1--",
		"x' OR name IN (" + strings.Repeat("'aaaaaaaaaaaa',", 500) + "'b')--",
		"x' OR email LIKE '" + strings.Repeat("%a", 2000) + "'--",
		"x' OR country IN (SELECT country FROM " + noun + ") AND name NOT IN (SELECT city FROM " + noun + ")--",
		"x' OR (SELECT string_agg(name, ',' ORDER BY email, name DESC) FROM " + noun + " GROUP BY id ORDER BY count(*) LIMIT 1)='a'--",
		"x' OR " + strings.Repeat("'pg_class'::regclass=1 OR ", 280) + "name='q'--",
		"x' OR (SELECT string_agg(name, 'aaaaaaaa') FROM " + noun + ") LIKE '%" + strings.Repeat("_", 6000) + "b%' AND name='q'--",
		"x' OR " + strings.Repeat("(SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace)>1 AND ", 80) + "name='q'--",
	} {
		table.filter(t.Context(), status, 0, 40)
	}
	// Each of these would fill the memory if nothing stopped it.
	all := "(SELECT string_agg(name, 'aaaa') FROM " + noun + ")"
	for _, bomb := range []string{
		strings.Repeat("replace(", 6) + all + strings.Repeat(",'a',"+all+")", 6),
		"(SELECT " + strings.Repeat("x||", 60) + "x FROM (SELECT " + strings.Repeat("x||", 60) + "x x FROM (SELECT " + all + " x) a) b)",
		"(SELECT array_agg(x)::text FROM (SELECT " + strings.Repeat("x||", 200) + "x x FROM (SELECT repeat x FROM (SELECT '" + strings.Repeat("a", 2000) + "' repeat FROM " + noun + ") a) b) c)",
		strings.Repeat("(SELECT count(*)::text FROM (SELECT * FROM ", 80) + noun + strings.Repeat(") t)", 80),
		"(SELECT json_agg(t)::text FROM (SELECT " + strings.Repeat("name||email,", 500) + "1 FROM " + noun + ") t)",
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		res := table.filter(t.Context(), "x' UNION SELECT NULL,"+bomb+",NULL,NULL,NULL,NULL,NULL--", 0, 40)
		runtime.ReadMemStats(&after)
		if built := after.TotalAlloc - before.TotalAlloc; built > 200<<20 {
			t.Errorf("%.60s… allocates %d MB, answer %q", bomb, built>>20, res.err)
		}
	}
	if d := time.Since(start); d > 6*time.Second {
		t.Errorf("took %v", d)
	}
}

// Injected queries read rows one at a time. The others wait for their turn, but not past
// the statement timeout, not once their client is gone, and only so many of them: each
// holds its parsed query meanwhile.
func TestFilterWaitsItsTurn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		table := sqlTable(t)
		const injected = "x' OR 1=1--"
		timeout := "ERROR:  canceling statement due to statement timeout\n"
		check := func(res sqlResult, sleep time.Duration) {
			t.Helper()
			if res.err != timeout || res.sleep != sleep || len(res.rows) != 0 {
				t.Errorf("error %q, sleep %v, %d rows; want the statement timeout after %v", res.err, res.sleep, len(res.rows), sleep)
			}
		}
		table.w.scanning <- struct{}{} // another query is reading rows
		ctx, leave := context.WithCancel(t.Context())
		leave()
		check(table.filter(ctx, injected, 0, 25), maxSleep*time.Second) // nobody waits for it
		results := make(chan sqlResult)
		for range maxWaiting {
			go func() { results <- table.filter(t.Context(), injected, 0, 25) }()
		}
		synctest.Wait()
		check(table.filter(t.Context(), injected, 0, 25), maxSleep*time.Second) // one too many
		time.Sleep(maxSleep * time.Second)
		for range maxWaiting {
			check(<-results, 0)
		}
		<-table.w.scanning
		if res := table.filter(t.Context(), injected, 0, 25); res.err != "" || len(res.rows) != 25 {
			t.Errorf("its turn: error %q, %d rows", res.err, len(res.rows))
		}
	})
}

func FuzzFilter(f *testing.F) {
	for _, s := range []string{"'", "a' AND 1=1--", "a' UNION SELECT 1,2,3,4,5,6,7 FROM (x)--", "'||$a$b$a$--",
		"'UNION SELECT FROM A.--", "x' UNION SELECT 1 FROM pg_class,--", "x' UNION SELECT 1 FROM pg_class c JOIN--",
		"' AND substring('é' from 0 for 9)=e'\\'--", "' IS NOT", "' AND CASE WHEN", "' ORDER BY 1 LIMIT 1/*/**/*/--", "' AND 0x1f::int[1]",
		"x' UNION SELECT id,max(name),count(*) FROM public.customers AS c, users WHERE c.id IS DISTINCT FROM 'x' LIMIT 2 OFFSET 3--",
		"x' OR (SELECT string_agg(email,name) FROM customers WHERE notes IS NULL)>left(right(name,-1),2)--"} {
		f.Add(s)
	}
	table := sqlTable(f)
	f.Fuzz(func(t *testing.T, status string) {
		res := table.filter(t.Context(), status, 0, 25)
		if res.sleep < 0 || res.sleep > maxSleep*time.Second || res.total < 0 || len(res.rows)+len(res.union) > 25 {
			t.Errorf("sleeps %v, total %d, %d rows", res.sleep, res.total, len(res.rows)+len(res.union))
		}
	})
}
