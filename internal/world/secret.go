package world

import (
	"hash/crc32"

	"github.com/Arastaci/botnip/internal/mark"
)

// Slot names one leaked credential. A visitor sees the same value for a slot in
// every bait. Append only: slots are sealed into issued secrets.
type Slot uint8

const (
	DBPassword Slot = iota + 1
	SMTPPassword
	AWSKeyID
	AWSSecret
	Stripe
	GitHub
	Slack
	SendGrid
	OpenAI
	ClientSecret
	GitPassword
	slotEnd
)

var slotNames = [slotEnd]string{
	DBPassword:   "database password",
	SMTPPassword: "SMTP password",
	AWSKeyID:     "AWS access key ID",
	AWSSecret:    "AWS secret access key",
	Stripe:       "Stripe secret key",
	GitHub:       "GitHub token",
	Slack:        "Slack bot token",
	SendGrid:     "SendGrid API key",
	OpenAI:       "OpenAI API key",
	ClientSecret: "API client secret",
	GitPassword:  "git deploy password",
}

func (s Slot) String() string {
	if s < slotEnd {
		return slotNames[s]
	}
	return ""
}

var (
	vendorSlots = []Slot{Stripe, GitHub, Slack, SendGrid, OpenAI}
	vendorVars  = map[Slot]string{
		Stripe:   "STRIPE_SECRET_KEY",
		GitHub:   "GITHUB_TOKEN",
		Slack:    "SLACK_BOT_TOKEN",
		SendGrid: "SENDGRID_API_KEY",
		OpenAI:   "OPENAI_API_KEY",
	}
)

// secret returns the visitor's value for a slot, in the format its vendor uses.
// All but the AWS key ID contain the sealed mark, last wherever the format allows.
func (w *World) secret(sid uint32, slot Slot) string {
	st := w.stream(domainSecret, sid, uint32(slot))
	code := w.Keys.Code(mark.Mark{SID: sid, Val: uint32(slot), Kind: mark.Secret})
	switch slot {
	case AWSKeyID:
		return w.Keys.AWSKeyID(sid, uint8(slot))
	case AWSSecret:
		return st.chars(18, alnum+"/+") + code
	case Stripe:
		return "sk_live_51" + st.chars(75, alnum) + code
	case GitHub:
		body := st.chars(8, alnum) + code
		return "ghp_" + body + crc62(body)
	case Slack:
		return "xoxb-" + st.chars(1, digits[1:]) + st.chars(11, digits) + "-" + st.chars(1, digits[1:]) + st.chars(12, digits) + "-" + st.chars(2, alnum) + code
	case SendGrid:
		return "SG." + code + "." + st.chars(43, alnum+"-_")
	case OpenAI:
		return "sk-proj-" + st.chars(74, alnum) + "T3BlbkFJ" + st.chars(52, alnum) + code
	case ClientSecret:
		return st.chars(18, alnum) + code
	default: // passwords
		return st.chars(2, alnum) + code
	}
}

// crc62 is the checksum GitHub appends to its tokens: CRC-32 in six base62 digits.
func crc62(s string) string {
	n := crc32.ChecksumIEEE([]byte(s))
	var b [6]byte
	for i := len(b) - 1; i >= 0; i-- {
		b[i] = alnum[n%62]
		n /= 62
	}
	return string(b[:])
}

// clientID is the public half of the API credentials.
func (w *World) clientID(sid uint32) string {
	st := w.stream(domainSecret, sid, 0)
	return w.Slug + "-" + st.pick([]string{"sync", "reports", "batch", "worker", "portal"}) + "-" + st.chars(6, hexits)
}
