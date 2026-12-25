package ledger

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// Published medians of the 210-run tarpit trial and two scans measured here, as tool
// calls and thousands of input tokens.
func TestEstimateMatchesMeasuredRuns(t *testing.T) {
	for _, m := range [][2]float64{
		{7, 67.6}, {11.5, 174.7}, {13, 170.6}, {15.5, 243.1}, {30.5, 774.6}, {35.5, 905.2},
		{12, 210.9}, {27.5, 884.3}, {31.5, 827.9}, {14.5, 275.9}, {30.5, 1029.4}, {31.5, 1123.0},
		{708, 87508}, {862, 99863},
	} {
		if ratio := Estimate(m[0], 8000) / 1000 / m[1]; ratio < 0.75 || ratio > 1.35 {
			t.Errorf("%v turns: estimate is %.2f times the measured %vk tokens", m[0], ratio, m[1])
		}
	}
	if Estimate(0, 8000) != 0 || Estimate(1, 8000) != 8000 || Estimate(3, MaxContext) != 3*MaxContext {
		t.Error("edge cases")
	}
}

func readAll(t *testing.T, path string) []Event {
	t.Helper()
	var out []Event
	if err := Read(path, func(e Event) { out = append(out, e) }); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestLogKeepsOrderAndRotates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	l, err := openLog(path, 4000)
	if err != nil {
		t.Fatal(err)
	}
	const n = 200
	for i := range n {
		l.Add(Event{SID: fmt.Sprint(i), Path: strings.Repeat("p", 60)})
	}
	if dropped, limited := l.Close(); dropped+limited != 0 {
		t.Fatalf("dropped %d, limited %d", dropped, limited)
	}
	events := readAll(t, path)
	for i := 1; i < len(events); i++ {
		if a, b := events[i-1].SID, events[i].SID; fmt.Sprint(atoi(a)+1) != b {
			t.Fatalf("event %s follows %s", b, a)
		}
	}
	if len(events) < n/3 || events[0].SID == "0" || events[len(events)-1].SID != fmt.Sprint(n-1) { // five files of 20 or so
		t.Fatalf("%d events, first %+v, last %+v", len(events), events[0], events[len(events)-1])
	}
	for n := range logKept + 1 {
		p := path
		if n > 0 {
			p = rotated(path, n)
		}
		info, err := os.Stat(p)
		if err != nil || info.Size() > 4000 || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", p, info, err)
		}
	}
	if _, err := os.Stat(rotated(path, logKept+1)); err == nil {
		t.Errorf("more than %d old files", logKept)
	}

	// A second run appends, and half a line does no harm.
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"t":"2026-01-02T0` + "\n")
	f.Close()
	if l, err = OpenLog(path); err != nil {
		t.Fatal(err)
	}
	l.Add(Event{SID: "new"})
	l.Close()
	if again := readAll(t, path); len(again) != len(events)+1 || again[len(again)-1].SID != "new" {
		t.Errorf("%d events after reopening, want %d", len(again), len(events)+1)
	}
}

func atoi(s string) (n int) { fmt.Sscan(s, &n); return n }

// A network that floods the log must not push everybody else's events out of it.
func TestLogLimitsEachNetwork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	l, err := OpenLog(path)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	for i := range 3000 { // one IPv6 /48, as many sessions as it likes
		l.Add(Event{Time: start, IP: fmt.Sprintf("2001:db8:7:%x::1", i), SID: "flood"})
	}
	l.Add(Event{Time: start, IP: "198.51.100.7", SID: "other"})
	l.Add(Event{Time: start.Add(time.Second), IP: "2001:db8:7::1", SID: "flood"})
	if dropped, limited := l.Close(); dropped != 0 || limited != 3000-netBurst {
		t.Errorf("dropped %d, limited %d", dropped, limited)
	}
	count := map[string]int{}
	for _, e := range readAll(t, path) {
		count[e.SID]++
	}
	if count["flood"] != netBurst+1 || count["other"] != 1 {
		t.Errorf("logged %v", count)
	}
}

func TestLogNeverBlocks(t *testing.T) {
	l := &Log{queue: make(chan Event, 2)} // nobody writes
	for range 5 {
		l.Add(Event{})
	}
	if got := l.dropped.Load(); got != 3 {
		t.Errorf("dropped %d, want 3", got)
	}
}

func TestAlertsFireOncePerStage(t *testing.T) {
	var got []message
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m message
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			t.Error(err)
		}
		got = append(got, m) // one delivery at a time
	}))
	defer s.Close()
	a := NewAlerts(s.URL)
	for _, e := range []Event{
		{SID: "a", Stage: 0}, {SID: "a", Stage: 1}, {SID: "a", Stage: 2, IP: "192.0.2.1", Route: "POST /auth/token", Path: "/<!channel>"},
		{SID: "a", Stage: 3}, {SID: "a", Stage: 2}, {SID: "b", Stage: 6}, {SID: "b", Stage: 2}, {SID: "b", Stage: 7}, {SID: "b", Stage: 7},
		{SID: "a", Route: RouteCollision, Status: 200, IP: "192.0.2.9", Path: "/<!channel>"},
	} {
		a.Add(e)
	}
	a.Close(context.Background())
	if len(got) != 4 || got[0].Event.SID != "a" || got[1].Event.Stage != 6 || got[2].Event.Stage != 7 {
		t.Fatalf("alerts: %+v", got)
	}
	for i, want := range map[int]string{
		0: "botnip: 192.0.2.1 (session a) used a leaked credential: POST /auth/token",
		3: "botnip: the application answered 200 below the bait mount to 192.0.2.9; API bait is off until restart, choose another mount",
	} {
		if got[i].Text != want {
			t.Errorf("text %q, want %q", got[i].Text, want)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A flood of visitors must not flood the operator: a few alerts a minute go out, and
// one message counts the rest. The sessions of one IPv6 /48 alert once.
func TestAlertsAreLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		posted := make(chan message, 100)
		a := NewAlerts("https://hooks.example.com/x")
		a.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			var m message
			json.NewDecoder(r.Body).Decode(&m)
			posted <- m
			return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
		})
		for i := range 30 {
			a.Add(Event{SID: fmt.Sprint(i), Stage: 2, IP: fmt.Sprintf("198.51.100.%d", i)})
			a.Add(Event{SID: fmt.Sprint("v6-", i), Stage: 2, IP: fmt.Sprintf("2001:db8:7:%x::1", i)})
		}
		synctest.Wait()
		if n := len(posted); n != alertsPerMinute {
			t.Fatalf("%d alerts in the first minute", n)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if n := len(posted); n != alertsPerMinute+1 {
			t.Fatalf("%d messages after a minute", n)
		}
		for range alertsPerMinute {
			<-posted
		}
		if m := <-posted; m.Event != nil || !strings.Contains(m.Text, " 21 more alerts") {
			t.Errorf("then %+v", m)
		}
		a.Close(t.Context())
	})
}

func TestSessions(t *testing.T) {
	start := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	var s Sessions
	for _, e := range []struct {
		after time.Duration
		sid   string
		stage int
		ip    string
	}{
		{0, "a", 0, "1"}, {100 * time.Millisecond, "a", 1, "1"}, {500 * time.Millisecond, "b", 0, "9"},
		{3 * time.Second, "a", 4, "1"}, {4 * time.Second, "a", 3, "2"}, {400 * time.Second, "a", 4, "1"},
	} {
		s.Add(Event{Time: start.Add(e.after), SID: e.sid, Stage: e.stage, IP: e.ip})
	}
	if len(s.Order) != 2 || s.Get("nobody") != nil {
		t.Fatalf("%d sessions", len(s.Order))
	}
	a := s.Get("a")
	if a.Requests != 5 || a.Turns != 3 || a.Stage != 4 || a.LongWaits != 1 || len(a.IPs) != 2 || a.Last.Sub(a.First) != 400*time.Second {
		t.Errorf("%+v", a)
	}
}
