package ledger

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Reading bait proves nothing: crawlers do it. These stages take intent.
var alertStages = []struct {
	stage int
	what  string
}{
	{7, "opened a sealed export"},
	{5, "forged a privileged token"},
	{2, "used a leaked credential"},
}

const (
	alertQueue      = 64
	alertTimeout    = 5 * time.Second
	alertSessions   = 65_536 // remembered, in two generations
	alertsPerMinute = 10     // more are summed up once a minute
)

// Alerts posts to a webhook when a session first reaches one of those stages.
type Alerts struct {
	url    string
	client http.Client
	queue  chan message
	quit   chan struct{}
	done   chan struct{}
	lost   atomic.Int64 // the queue was full

	mu        sync.Mutex
	seen, old map[string]int // highest stage alerted, by session or IPv6 /48; old is the generation before
}

// message is understood by Slack and by anything that reads JSON.
type message struct {
	Text  string `json:"text"`
	Event *Event `json:"event,omitempty"`
}

// NewAlerts starts delivering to url.
func NewAlerts(url string) *Alerts {
	a := &Alerts{url: url, client: http.Client{Timeout: alertTimeout}, queue: make(chan message, alertQueue),
		quit: make(chan struct{}), done: make(chan struct{}), seen: map[string]int{}}
	go a.run()
	return a
}

// run delivers at most alertsPerMinute alerts a minute, then sums up the rest: a flood
// of visitors must not flood the operator.
func (a *Alerts) run() {
	defer close(a.done)
	minute := time.NewTicker(time.Minute)
	defer minute.Stop()
	sent, held := 0, int64(0)
	deliver := func(m message) {
		if sent < alertsPerMinute {
			sent++
			a.post(m)
		} else {
			held++
		}
	}
	sumUp := func() {
		if n := held + a.lost.Swap(0); n > 0 {
			a.post(message{Text: fmt.Sprintf("botnip: %d more alerts in the last minute; botnip stats shows every session", n)})
		}
		sent, held = 0, 0
	}
	for {
		select {
		case m := <-a.queue:
			deliver(m)
		case <-minute.C:
			sumUp()
		case <-a.quit:
			for len(a.queue) > 0 {
				deliver(<-a.queue)
			}
			sumUp()
			return
		}
	}
}

// Add queues an alert if e is the first of its session at a stage, or turned the API
// off. Sessions of one IPv6 /48 count as one: a single site has tens of thousands. It
// never blocks.
func (a *Alerts) Add(e Event) {
	if e.Route == RouteCollision {
		a.send(message{fmt.Sprintf("botnip: the application answered %d below the bait mount to %s; API bait is off until restart, choose another mount",
			e.Status, e.IP), &e})
		return
	}
	key := e.SID
	if ip, err := netip.ParseAddr(e.IP); err == nil && ip.Is6() {
		network, _ := ip.Prefix(48)
		key = network.String()
	}
	for _, s := range alertStages {
		if e.Stage < s.stage {
			continue
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.stage(key) >= s.stage {
			return
		}
		if len(a.seen) >= alertSessions/2 {
			a.old, a.seen = a.seen, map[string]int{}
		}
		a.seen[key] = s.stage
		// Only values made here go into the text; a path could carry chat markup.
		a.send(message{fmt.Sprintf("botnip: %s (session %s) %s: %s", e.IP, e.SID, s.what, e.Route), &e})
		return
	}
}

// stage is the highest one alerted for key. The caller holds mu.
func (a *Alerts) stage(key string) int {
	if s, ok := a.seen[key]; ok {
		return s
	}
	return a.old[key]
}

func (a *Alerts) send(m message) {
	select {
	case a.queue <- m:
	default:
		a.lost.Add(1)
	}
}

func (a *Alerts) post(m message) {
	body, err := json.Marshal(m)
	if err != nil {
		return // unreachable: a message holds nothing json rejects
	}
	res, err := a.client.Post(a.url, "application/json", bytes.NewReader(body))
	if err == nil {
		res.Body.Close()
		if res.StatusCode/100 != 2 {
			err = fmt.Errorf("status %s", res.Status)
		}
	}
	if err != nil {
		slog.Warn("botnip: alert not delivered", "text", m.Text, "error", err)
	}
}

// Close delivers what is queued until ctx ends. Alerts added later are lost.
func (a *Alerts) Close(ctx context.Context) {
	close(a.quit)
	select {
	case <-a.done:
	case <-ctx.Done():
	}
}
