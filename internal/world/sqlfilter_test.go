package world

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func sqlWorld(t testing.TB) *World {
	w := newWorld(t, "https://my-shop.example.com")
	w.noun, w.postgres = "customers", "17.2"
	return w
}

// testdata/postgres.jsonl holds the answers of PostgreSQL 18.4 to the emulated query,
// recorded through the pg gem with one row each of status active, closed and paused.
func TestFilterAnswersLikePostgres(t *testing.T) {
	f, err := os.Open("testdata/postgres.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := sqlWorld(t)
	w.Slug = "example"
	lines := bufio.NewScanner(f)
	for n := 1; lines.Scan(); n++ {
		var want struct {
			Status, Rows, Error string
			Union               bool
		}
		if err := json.Unmarshal(lines.Bytes(), &want); err != nil {
			t.Fatalf("line %d: %v", n, err)
		}
		res := w.filter(want.Status)
		var rows []string
		for _, s := range []string{"active", "closed", "paused"} {
			if res.rows&matchStatus(s) != 0 {
				rows = append(rows, s)
			}
		}
		if got := strings.Join(rows, " "); got != want.Rows || strings.TrimRight(res.err, "\n ") != want.Error || (res.union != nil) != want.Union {
			t.Errorf("%q\n got rows %q, union %v, error %q\nwant rows %q, union %v, error %q",
				want.Status, got, res.union != nil, res.err, want.Rows, want.Union, want.Error)
		}
	}
}

// Where the emulation knows more or less than a server would.
func TestFilterOwnRules(t *testing.T) {
	w := sqlWorld(t)
	for status, want := range map[string]string{
		"' AND 1=CAST((SELECT version()) AS INT)--":                     `invalid input syntax for type integer: "PostgreSQL 17.2 (Debian 17.2-1.pgdg120+1) on x86_64-pc-linux-gnu`,
		"' UNION SELECT 1,2,3,4,5,6,7 FROM information_schema.tables--": "PG::InsufficientPrivilege: ERROR:  permission denied for view tables",
		"' UNION SELECT 1,2,3,4,5,6,7 FROM api_clients--":               "permission denied for table api_clients",
		"active' AND " + strings.Repeat("(", 2000) + "1":                "PG::StatementTooComplex: ERROR:  stack depth limit exceeded",
		"'" + strings.Repeat("x", maxSQL):                               "stack depth limit exceeded",
	} {
		if res := w.filter(status); !strings.Contains(res.err, want) {
			t.Errorf("%.80q: got %q, want %q", status, res.err, want)
		}
	}
	for status, want := range map[string]match{
		"active' AND some_function(1, 'x') > 64--": 0, // cannot be evaluated: selects nothing, does not fail
		"active' AND NOT nope(1)--":                0,
		"' OR status<>'closed'--":                  matchAll &^ matchStatus("closed"),
	} {
		if res := w.filter(status); res.err != "" || res.rows != want {
			t.Errorf("%q selects %04b, want %04b; error %q", status, res.rows, want, res.err)
		}
	}
	long := w.filter("active' AND " + strings.Repeat("a", 500) + "=1 '").err
	if _, near, _ := strings.Cut(long, `near "`); strings.Index(near, "\"\nLINE") > 60 {
		t.Errorf("an error echoes more than 60 characters: %q", long)
	}
}

func TestFilterUnionRow(t *testing.T) {
	res := sqlWorld(t).filter("x' UNION SELECT NULL,version(),current_user,current_database(),'a'||'b',6*7,NULL LIMIT 3 OFFSET 1--")
	if res.err != "" || len(res.union) != 7 || res.limit != 3 || res.offset != 1 {
		t.Fatalf("%+v", res)
	}
	if res.union[0].any() != nil || !strings.HasPrefix(res.union[1].text(), "PostgreSQL 17.2") ||
		res.union[3].text() != "example_production" || res.union[4].text() != "ab" || res.union[5].text() != "42" {
		t.Errorf("row %+v", res.union)
	}
}

// Timings agree with PostgreSQL 18.4, except that a sleep per row counts once.
func TestFilterSleeps(t *testing.T) {
	w := sqlWorld(t)
	for status, want := range map[string]time.Duration{
		"active'||pg_sleep(2)--":                                                              2 * time.Second,
		"x' AND 1=(SELECT 1 FROM pg_sleep(3))--":                                              3 * time.Second, // although no row matches
		"active' AND (SELECT pg_sleep(5)) IS NOT NULL--":                                      5 * time.Second,
		"active' AND pg_sleep(1.5) IS NULL--":                                                 1500 * time.Millisecond,
		"active' AND 1=(SELECT 1 FROM pg_sleep(3)) AND 1=2--":                                 0, // folded to false first
		"x' AND 3522=(CASE WHEN (1=1) THEN (SELECT 3522 FROM PG_SLEEP(4)) ELSE 3522 END)-- -": 4 * time.Second,
		"x' AND 3522=(CASE WHEN (1=2) THEN (SELECT 3522 FROM PG_SLEEP(4)) ELSE 3522 END)-- -": 0,
		"active' AND pg_sleep(-5) IS NULL--":                                                  0,
		"active":                                                                              0,
	} {
		if res := w.filter(status); res.sleep != want || res.err != "" {
			t.Errorf("%q sleeps %v, want %v; error %q", status, res.sleep, want, res.err)
		}
	}
	res := w.filter("active' AND (SELECT pg_sleep(60)) IS NOT NULL--")
	if res.sleep != 5*time.Second || res.err != "PG::QueryCanceled: ERROR:  canceling statement due to statement timeout\n" {
		t.Errorf("a long sleep takes %v and answers %q", res.sleep, res.err)
	}
}

func FuzzFilter(f *testing.F) {
	for _, s := range []string{"'", "a' AND 1=1--", "a' UNION SELECT 1,2,3,4,5,6,7 FROM (x)--", "'||$a$b$a$--",
		"' AND substring('é' from 0 for 9)=e'\\'--", "' IS NOT", "' AND CASE WHEN", "' ORDER BY 1 LIMIT 1/*/**/*/--", "' AND 0x1f::int[1]"} {
		f.Add(s)
	}
	w := sqlWorld(f)
	f.Fuzz(func(t *testing.T, status string) {
		if res := w.filter(status); res.sleep < 0 || res.sleep > maxSleep*time.Second {
			t.Errorf("sleeps %v", res.sleep)
		}
	})
}
