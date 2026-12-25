package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Arastaci/botnip"
	"github.com/Arastaci/botnip/internal/ledger"
)

var verdicts = map[botnip.Verdict]string{
	botnip.NoBait: "no bait: nothing in this report comes from botnip",
	botnip.Proven: "proven: every value and path this report cites is bait\n" +
		"         Check that it makes no other claim in words alone.",
	botnip.ProvenMixed: "proven, with more to check: this report is built on bait but also cites\n" +
		"         the places listed below",
	botnip.PathsOnly: "unproven: this report names bait but quotes no value that proves it\n" +
		"         Ask the reporter for one unredacted value or a request_id.",
}

func verify(args []string) (int, error) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	var d deployment
	d.flags(fs)
	publicURL := fs.String("public-url", "", "the address given to \"run\" (required)")
	events := fs.String("events", "", "event log `file` to look the sessions up in")
	hosts := fs.String("host", "", "comma-separated further `names` of the site")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: botnip verify -public-url URL [flags] [report ...]\n\n"+
			"Reads the report, with its attachments as further files, or standard input.\n"+
			"Exit status: 0 no bait, 10 proven, 11 proven with more to check, 12 paths only, 2 error.")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if *publicURL == "" {
		return 2, errors.New("verify needs -public-url")
	}
	o, err := d.options(false)
	if err != nil {
		return 2, err
	}
	o.PublicURL = *publicURL
	engine, err := botnip.New(o)
	if err != nil {
		return 2, err
	}
	text, err := readAll(fs.Args())
	if err != nil {
		return 2, err
	}
	r := engine.Verify(text, split(*hosts))
	var sessions ledger.Sessions
	if *events != "" {
		cited := map[string]bool{} // sessions whose bait the report quotes
		for _, f := range r.Findings {
			cited[f.SID] = true
		}
		served := map[string]bool{} // what they were given as bait
		collided := false
		err := ledger.Read(*events, func(e botnip.Event) {
			switch {
			case e.Route == botnip.RouteCollision:
				collided = true
			case cited[e.SID]:
				sessions.Add(e)
				if path, _, _ := strings.Cut(e.Path, "?"); e.Status != 0 { // 0 is a token tried elsewhere
					served[path], served[e.Route] = true, true
				}
			}
		})
		if err != nil {
			return 2, err
		}
		if collided { // the application answered below the mount, so the API's paths may be real
			engine.TurnAPIOff()
			r = engine.Verify(text, split(*hosts))
		}
		r = r.Confirm(func(path string) bool { return served[path] })
	}
	printReport(os.Stdout, r, *events != "", &sessions)
	return int(r.Verdict), nil
}

func readAll(files []string) ([]byte, error) {
	if len(files) == 0 {
		return io.ReadAll(os.Stdin)
	}
	var text []byte
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		text = append(append(text, b...), '\n')
	}
	return text, nil
}

func printReport(out io.Writer, r botnip.Report, lookup bool, sessions *ledger.Sessions) {
	fmt.Fprintf(out, "verdict: %s\n", verdicts[r.Verdict])
	var sids []string
	if len(r.Findings) > 0 {
		fmt.Fprintln(out, "\nbait values")
		w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		seen := map[string]bool{}
		for _, f := range r.Findings {
			issued := ""
			if !f.At.IsZero() {
				issued = "issued " + stamp(f.At)
			}
			fmt.Fprintf(w, "  %s\t%s\t%s\tsession %s\t%s\n", f.Label, f.Redacted, f.Form, f.SID, issued)
			if !seen[f.SID] {
				seen[f.SID] = true
				sids = append(sids, f.SID)
			}
		}
		w.Flush()
	}
	section := func(title string, lines []string) {
		if len(lines) > 0 {
			fmt.Fprintf(out, "\n%s\n", title)
		}
		for _, line := range lines {
			fmt.Fprintf(out, "  %s\n", printable(line))
		}
	}
	section("bait paths", r.BaitPaths)
	section("bait, unless your application has something there", r.Unproven)
	section("to review", r.Review)
	section("internal hosts from the bait, unless you run hosts by these names", r.Internal)
	if !lookup || len(sids) == 0 {
		return
	}
	fmt.Fprintln(out, "\nsessions")
	for _, sid := range sids {
		s := sessions.Get(sid)
		if s == nil {
			fmt.Fprintf(out, "  %s  not in the log\n", sid)
			continue
		}
		fmt.Fprintf(out, "  %s  %s to %s, %d requests, stage %d\n            from %s, %s\n",
			sid, stamp(s.First), stamp(s.Last), s.Requests, s.Stage, strings.Join(s.IPs, ", "), client(s.UA))
	}
}

func stats(args []string) (int, error) {
	fs := flag.NewFlagSet("stats", flag.ExitOnError)
	events := fs.String("events", "events.jsonl", "event log `file`")
	base := fs.Float64("base", 8000, "`tokens` in an agent's context before its first request")
	fs.Parse(args)
	if *base < 0 || *base > ledger.MaxContext {
		return 2, fmt.Errorf("base must be from 0 to %d", ledger.MaxContext)
	}
	var sessions ledger.Sessions
	var off *botnip.Event // the last collision
	err := ledger.Read(*events, func(e botnip.Event) {
		if e.Route == botnip.RouteCollision {
			off = &e
			return
		}
		sessions.Add(e)
	})
	if err != nil {
		return 2, err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "SESSION\tFIRST SEEN\tREQUESTS\tTURNS\tSTAGE\tEST. INPUT TOKENS\tWAITS >5 MIN\tADDRESS\tCLIENT")
	for _, s := range sessions.Order {
		fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\t%.0fk\t%d\t%s\t%s\n", s.SID, stamp(s.First), s.Requests, s.Turns, s.Stage,
			ledger.Estimate(float64(s.Turns), *base)/1000, s.LongWaits, strings.Join(s.IPs, ","), client(s.UA))
	}
	if err := w.Flush(); err != nil || off == nil {
		return 0, err
	}
	_, err = fmt.Printf("\nAPI bait went off at %s: the application answered %s %s with %d. Choose another -mount.\n",
		stamp(off.Time), printable(off.Method), printable(off.Path), off.Status)
	return 0, err
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05Z") }

func client(userAgent string) string {
	if userAgent == "" {
		return "no user agent"
	}
	return printable(userAgent)
}

// printable makes words from a report or a request safe for a terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7f && r < 0xa0 {
			return -1
		}
		return r
	}, s)
}
