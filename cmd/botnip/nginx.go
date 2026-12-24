package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"regexp"
	"slices"
	"strings"
	"text/template"

	"github.com/Arastaci/botnip"
)

// location is one regex location of the generated configuration.
type location struct {
	Match  string
	Errors string // statuses handed to bait
}

var snippet = template.Must(template.New("").Parse(`# botnip: paste into the server block, above other regex locations (one that denies
# dotfiles would answer first). All other traffic never reaches botnip.
{{range $l := .Locations}}
location ~ {{.Match}} {
{{- if $.Upstream}}
    proxy_pass {{$.Upstream}};
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    # copy any extra proxy_set_header lines from your main location
    proxy_intercept_errors on;
    recursive_error_pages on;
    error_page {{.Errors}} = @botnip;
{{- else}}
    try_files $uri @botnip;
{{- end}}
}
{{end}}
location @botnip {
{{- if .Upstream}}
    set $bn_xpb $upstream_http_x_powered_by;
    set $bn_srv $upstream_http_server;
{{- end}}
    proxy_pass http://{{.Sidecar}};
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
{{- if .Upstream}}
    proxy_set_header X-Upstream-Powered-By $bn_xpb;
    proxy_set_header X-Upstream-Server $bn_srv;
{{- end}}
    error_page 502 504 = @botnip_down;
}

# Without botnip these paths are plain 404s again.
location @botnip_down {
    return 404;
}
`))

func nginx(args []string) (int, error) {
	fs := flag.NewFlagSet("nginx", flag.ExitOnError)
	var d deployment
	d.flags(fs)
	upstream := fs.String("upstream", "", "`URL` nginx proxies the site to")
	static := fs.Bool("static", false, "nginx serves the site from files")
	sidecar := fs.String("sidecar", "127.0.0.1:8099", `address "botnip run" listens on`)
	miss := fs.String("miss", "404,410", "`statuses` with which the application refuses unknown paths")
	fs.Parse(args)
	if (*upstream != "") == *static {
		return 2, errors.New("nginx needs either -upstream URL or -static")
	}
	if _, _, err := net.SplitHostPort(*sidecar); err != nil {
		return 2, fmt.Errorf("sidecar %q: want host:port", *sidecar)
	}
	o, err := d.options(false)
	if err != nil {
		return 2, err
	}
	// No bait is rendered here, so any valid address will do.
	o.PublicURL = "http://localhost"
	if o.MissStatuses, err = parseStatuses(*miss); err != nil {
		return 2, err
	}
	engine, err := botnip.New(o)
	if err != nil {
		return 2, err
	}

	omit := []string{"actuator", "dotnet"} // nothing serves these from plain files
	if !*static {
		omit = nil
		target, err := parseUpstream(*upstream)
		if err != nil {
			return 2, err
		}
		probe, err := inspect(engine, newProxy(engine, target), target, *miss)
		if err != nil {
			return 1, err
		}
		if probe != nil && probe.Fallback {
			return 1, errors.New(`the application answers unknown paths with its own page, which nginx cannot tell from a real one; use "botnip run -upstream" instead`)
		}
		if probe != nil {
			omit = probe.Suppressed
		}
	}
	return 0, snippet.Execute(os.Stdout, map[string]any{
		"Locations": locations(engine, omit, o.MissStatuses),
		"Upstream":  *upstream,
		"Sidecar":   *sidecar,
	})
}

// locations groups the bait paths by the statuses that count as a refusal there.
func locations(e *botnip.Engine, omit []string, miss []int) []location {
	var dotfiles, files []string
	api := false
	for _, r := range e.Routes() {
		switch {
		case slices.Contains(omit, r.Family):
		case r.Family == "api":
			api = true
		case r.Family == "env" || r.Family == "git":
			dotfiles = append(dotfiles, regexp.QuoteMeta(r.Path[1:]))
		default:
			files = append(files, regexp.QuoteMeta(r.Path[1:]))
		}
	}
	statuses := func(extra ...int) string {
		all := append(extra, miss...)
		slices.Sort(all)
		return strings.Trim(fmt.Sprint(slices.Compact(all)), "[]")
	}
	var out []location
	if dotfiles != nil {
		out = append(out, location{"^/(?:" + strings.Join(dotfiles, "|") + ")$", statuses(403)})
	}
	if files != nil {
		out = append(out, location{"^/(?:" + strings.Join(files, "|") + ")$", statuses()})
	}
	if api {
		out = append(out, location{"^" + regexp.QuoteMeta(e.Mount()) + "(?:/|$)", statuses(405)})
	}
	return out
}
