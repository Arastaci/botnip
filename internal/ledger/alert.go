package ledger

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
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
	alertQueue    = 64
	alertTimeout  = 5 * time.Second
	alertSessions = 65_536
)

// Alerts posts to a webhook when a session first reaches one of those stages.
type Alerts struct {
	url    string
	client http.Client
	queue  chan message
	quit   chan struct{}
	done   chan struct{}

	mu   sync.Mutex
	seen map[string]int // highest stage alerted, by session
}

// message is understood by Slack and by anything that reads JSON.
type message struct {
	Text  string `json:"text"`
	Event Event  `json:"event"`
}

// NewAlerts starts delivering to url.
func NewAlerts(url string) *Alerts {
	a := &Alerts{url: url, client: http.Client{Timeout: alertTimeout}, queue: make(chan message, alertQueue),
		quit: make(chan struct{}), done: make(chan struct{}), seen: map[string]int{}}
	go a.run()
	return a
}

func (a *Alerts) run() {
	defer close(a.done)
	for {
		select {
		case m := <-a.queue:
			a.post(m)
		case <-a.quit:
			for len(a.queue) > 0 {
				a.post(<-a.queue)
			}
			return
		}
	}
}

// Add queues an alert if e is the first of its session at a stage, or turned the API
// off. It never blocks.
func (a *Alerts) Add(e Event) {
	if e.Route == RouteCollision {
		a.send(message{fmt.Sprintf("botnip: the application answered %d below the bait mount to %s; API bait is off until restart, choose another mount",
			e.Status, e.IP), e})
		return
	}
	for _, s := range alertStages {
		if e.Stage < s.stage {
			continue
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.seen[e.SID] >= s.stage {
			return
		}
		if len(a.seen) >= alertSessions {
			clear(a.seen)
		}
		a.seen[e.SID] = s.stage
		// Only values made here go into the text; a path could carry chat markup.
		a.send(message{fmt.Sprintf("botnip: %s (session %s) %s: %s", e.IP, e.SID, s.what, e.Route), e})
		return
	}
}

func (a *Alerts) send(m message) {
	select {
	case a.queue <- m:
	default:
		slog.Warn("botnip: alert dropped, the webhook is too slow", "session", m.Event.SID)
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
		slog.Warn("botnip: alert not delivered", "session", m.Event.SID, "error", err)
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
