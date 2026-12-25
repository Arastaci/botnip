package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"text/template"

	"github.com/Arastaci/botnip"
)

// Files that no site publishes on purpose. nginx hands these paths to botnip without
// looking for a real file or asking the application, so the configuration cannot expose
// anything the operator has blocked. Every other bait file may have a real counterpart
// with access rules of its own, which only the application itself can apply.
var neverPublic = []string{"env", "git", "sql"}

var snippet = template.Must(template.New("").Parse(`# botnip: include this in the server block. No other request reaches botnip.
# A real file at one of these paths is no longer served.
{{range .Files}}location = {{.}} { recursive_error_pages on; error_page 404 = @botnip; return 404; }
{{end}}
{{- with .Mount}}
# Your application must not use this prefix. To give it away, add to your robots.txt:
#   Disallow: {{.}}/
location = {{.}} { recursive_error_pages on; error_page 404 = @botnip; return 404; }
location ^~ {{.}}/ { recursive_error_pages on; error_page 404 = @botnip; return 404; }
{{end}}
location @botnip {
    proxy_pass http://{{.Sidecar}};
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    recursive_error_pages on;
    error_page 502 504 = @botnip_down;
}

# Without botnip these paths are plain 404s.
location @botnip_down { return 404; }
`))

func nginx(args []string) (int, error) {
	fs := flag.NewFlagSet("nginx", flag.ExitOnError)
	var d deployment
	d.flags(fs)
	upstream := fs.String("upstream", "", "`URL` of the application, to check that it does not use the bait API's prefix")
	publicURL := fs.String("public-url", "", "address visitors use, which -upstream is asked under")
	sidecar := fs.String("sidecar", "127.0.0.1:8099", `address "botnip run" listens on`)
	fs.Parse(args)
	if _, _, err := net.SplitHostPort(*sidecar); err != nil {
		return 2, fmt.Errorf("sidecar %q: want host:port", *sidecar)
	}
	o, err := d.options(false)
	if err != nil {
		return 2, err
	}
	switch o.PublicURL = *publicURL; {
	case *upstream != "" && *publicURL == "":
		return 2, errors.New("-upstream needs -public-url, the name the application answers to")
	case *publicURL == "":
		o.PublicURL = "http://localhost" // no bait is rendered here, so any valid address will do
	}
	engine, err := botnip.New(o)
	if err != nil {
		return 2, err
	}
	if *upstream != "" {
		target, err := parseUpstream(*upstream)
		if err != nil {
			return 2, err
		}
		p, err := inspect(engine, newProxy(engine, target), target)
		if err != nil {
			return 1, err
		}
		if p == nil || !p.Fires {
			return 1, errors.New("the application could not be checked; leave out -upstream to go without")
		}
	}
	return 0, printSnippet(os.Stdout, engine, *sidecar)
}

func printSnippet(w io.Writer, e *botnip.Engine, sidecar string) error {
	var files []string
	mount := ""
	for _, r := range e.Routes() {
		switch {
		case r.Family == "api":
			mount = e.Mount()
		case slices.Contains(neverPublic, r.Family):
			files = append(files, r.Path)
		}
	}
	return snippet.Execute(w, map[string]any{"Files": files, "Mount": mount, "Sidecar": sidecar})
}
