// Package ledger records what visitors did with the bait and what it cost them.
package ledger

import "time"

// Event is one line of the log: one bait response, or one minted token tried
// elsewhere on the site. Request bodies, cookies and Authorization are never kept.
type Event struct {
	Time   time.Time `json:"t"` // end of the answer
	SID    string    `json:"sid"`
	Source string    `json:"src,omitempty"` // session of the address, when the credential belongs to another
	IP     string    `json:"ip"`
	UA     string    `json:"ua"`
	Method string    `json:"method"`
	Host   string    `json:"host"`
	Path   string    `json:"path"` // with query, at most 512 bytes
	Route  string    `json:"route"`
	Stage  int       `json:"stage"`
	Status int       `json:"status"`
	Bytes  int       `json:"bytes"`
	Held   int       `json:"held_ms,omitempty"` // how long the answer was delayed on purpose
}
