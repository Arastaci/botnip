package ledger

import (
	"slices"
	"time"
)

// Calibrated on two scans whose token use is known: context grows by this much per
// model call until the agent harness compacts it.
const (
	growthPerTurn = 1400
	MaxContext    = 124_000
)

// Estimate returns the input tokens an agent has read after the given number of
// turns, starting from a context of base tokens. Cost follows turns, not bytes:
// every turn sends the whole conversation again.
func Estimate(turns, base float64) float64 {
	k := min(turns, 1+(MaxContext-base)/growthPerTurn)
	return k*base + growthPerTurn*k*(k-1)/2 + (turns-k)*MaxContext
}

const (
	// A pause this long means the model was thinking: the 10th percentile of its
	// latency in the calibration scans. This estimates turns, it does not count them:
	// agents working in parallel from one address hide each other's pauses, and a
	// script that waits between two requests adds some.
	turnGap = 2 * time.Second
	// Model providers drop a cached prompt after five minutes without use.
	cacheLife = 300 * time.Second
)

// Session sums up what one visitor did.
type Session struct {
	SID         string
	First, Last time.Time
	IPs         []string
	UA          string // of the last request
	Requests    int
	Turns       int
	Stage       int // highest reached
	LongWaits   int // pauses after which a cached prompt has expired
}

// Sessions groups events by session, in order of first appearance.
type Sessions struct {
	Order []*Session
	byID  map[string]*Session
}

// Get returns the session with the given ID, or nil.
func (s *Sessions) Get(sid string) *Session { return s.byID[sid] }

// Add accounts for one event.
func (s *Sessions) Add(e Event) {
	v := s.byID[e.SID]
	if v == nil {
		if s.byID == nil {
			s.byID = map[string]*Session{}
		}
		v = &Session{SID: e.SID, First: e.Time}
		s.byID[e.SID] = v
		s.Order = append(s.Order, v)
	}
	gap := e.Time.Sub(v.Last) - time.Duration(e.Held)*time.Millisecond
	if v.Requests == 0 || gap >= turnGap {
		v.Turns++
	}
	if v.Requests > 0 && gap > cacheLife {
		v.LongWaits++
	}
	v.Requests++
	v.Stage = max(v.Stage, e.Stage)
	v.UA = e.UA
	if e.Time.After(v.Last) {
		v.Last = e.Time
	}
	if !slices.Contains(v.IPs, e.IP) {
		v.IPs = append(v.IPs, e.IP)
	}
}
