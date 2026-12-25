package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Arastaci/botnip"
	"github.com/Arastaci/botnip/internal/ledger"
)

const shutdownTime = 5 * time.Second

func run(args []string) (int, error) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	var d deployment
	d.flags(fs)
	publicURL := fs.String("public-url", "", "address visitors use, like https://shop.example.com (required)")
	listen := fs.String("listen", "127.0.0.1:8099", "`address` to serve on")
	upstream := fs.String("upstream", "", "`URL` of the application; leave empty when nginx proxies to it")
	miss := fs.String("miss", "404,410", "`statuses` with which the application refuses unknown paths")
	bypassCIDR := fs.String("bypass-cidr", "", "comma-separated `networks` that never see bait, such as your own scanners")
	bypassHeader := fs.String("bypass-header", "", `"Name: value" that turns bait off for a request`)
	trust := fs.String("trust-proxy", "", "comma-separated `networks` whose X-Forwarded-For is believed, besides loopback")
	events := fs.String("events", "events.jsonl", "`file` to log to; empty for none")
	webhook := fs.String("webhook", "", "`URL` told when a visitor uses bait (Slack format)")
	fs.Parse(args)
	if *publicURL == "" {
		return 2, errors.New("run needs -public-url")
	}
	o, err := d.options(true)
	if err != nil {
		return 2, err
	}
	o.PublicURL, o.BypassHeader = *publicURL, *bypassHeader
	var errs [3]error
	o.MissStatuses, errs[0] = parseStatuses(*miss)
	o.BypassCIDRs, errs[1] = parsePrefixes(*bypassCIDR)
	o.TrustProxies, errs[2] = parsePrefixes(*trust)
	if err := errors.Join(errs[:]...); err != nil {
		return 2, err
	}

	// Sinks first: an engine must not serve before it can report.
	var log *ledger.Log
	var alerts *ledger.Alerts
	if *webhook != "" {
		if u, err := url.Parse(*webhook); err != nil || u.Host == "" {
			return 2, fmt.Errorf("webhook %q is not a URL", *webhook)
		}
		alerts = ledger.NewAlerts(*webhook)
	}
	if *events != "" {
		if log, err = ledger.OpenLog(*events); err != nil {
			return 2, err
		}
	}
	o.OnEvent = func(e botnip.Event) {
		if log != nil {
			log.Add(e)
		}
		if alerts != nil {
			alerts.Add(e)
		}
	}
	engine, err := botnip.New(o)
	if err != nil {
		return 2, err
	}

	app := http.Handler(http.HandlerFunc(sidecar))
	if *upstream != "" {
		target, err := parseUpstream(*upstream)
		if err != nil {
			return 2, err
		}
		app = newProxy(engine, target)
		p, err := inspect(engine, app, target)
		if err != nil {
			return 1, err
		}
		if p != nil && !p.Fires {
			fmt.Fprintf(os.Stderr, "botnip: warning: %s\n", whyNot(p, *miss))
		}
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return 1, err
	}
	announce(os.Stderr, engine, *publicURL, listener.Addr().String(), *upstream)

	handler := engine.Wrap(app)
	if *upstream == "" {
		handler = warnUntrusted(engine, handler, os.Stderr)
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	failed := make(chan error, 1)
	go func() { failed <- server.Serve(listener) }()
	code := 0
	select {
	case err = <-failed:
		code = 1
	case <-ctx.Done():
		stop() // a second signal ends the process at once
	}

	deadline, cancel := context.WithTimeout(context.Background(), shutdownTime)
	defer cancel()
	server.Shutdown(deadline)
	if alerts != nil {
		alerts.Close(deadline)
	}
	if log != nil {
		dropped, limited := log.Close()
		if dropped > 0 {
			fmt.Fprintf(os.Stderr, "botnip: %d events were dropped because the log could not keep up\n", dropped)
		}
		if limited > 0 {
			fmt.Fprintf(os.Stderr, "botnip: %d events were left out of the log because their networks flooded it\n", limited)
		}
	}
	return code, err
}

func announce(w io.Writer, e *botnip.Engine, publicURL, listen, upstream string) {
	mode := "next to nginx"
	if upstream != "" {
		mode = "in front of " + upstream
	}
	fmt.Fprintf(w, "botnip: %s on %s, %s\n", publicURL, listen, mode)
	family := ""
	for _, r := range e.Routes() {
		if r.Family == "api" {
			fmt.Fprintf(w, "\n  %-9s %s/ (must not exist in your application)", r.Family, e.Mount())
			break
		}
		if upstream == "" && !slices.Contains(neverPublic, r.Family) {
			continue
		}
		if r.Family != family {
			fmt.Fprintf(w, "\n  %-9s", r.Family)
			family = r.Family
		}
		fmt.Fprint(w, " ", r.Path)
	}
	fmt.Fprint(w, "\n\n")
}

func parseUpstream(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.RawQuery != "" {
		return nil, fmt.Errorf("upstream %q: want a URL like http://127.0.0.1:3000", s)
	}
	return u, nil
}

// newProxy forwards requests to the application as they came in.
func newProxy(e *botnip.Engine, target *url.URL) http.Handler {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			if !e.TrustsPeer(pr.In) {
				// The application now sees botnip as its peer, and may believe what a peer
				// says about the client. A stranger must not say it through botnip.
				pr.SetXForwarded()
				for _, name := range clientIPHeaders {
					pr.Out.Header.Del(name)
				}
				if peer, _, err := net.SplitHostPort(pr.In.RemoteAddr); err == nil {
					pr.Out.Header.Set("X-Real-Ip", peer)
				}
				return
			}
			// ReverseProxy has removed these. Without them an application behind a TLS
			// terminator takes every request for plain HTTP and redirects forever.
			for _, name := range []string{"Forwarded", "X-Forwarded-Host", "X-Forwarded-Proto"} {
				if v := pr.In.Header[name]; v != nil {
					pr.Out.Header[name] = v
				}
			}
			hops := pr.In.Header["X-Forwarded-For"]
			if peer, _, err := net.SplitHostPort(pr.In.RemoteAddr); err == nil {
				hops = append(hops[:len(hops):len(hops)], peer)
			}
			if len(hops) > 0 {
				pr.Out.Header.Set("X-Forwarded-For", strings.Join(hops, ", "))
			}
		},
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			MaxIdleConnsPerHost:   256,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: time.Second,
			DisableCompression:    true, // pass the application's encoding through
			ForceAttemptHTTP2:     true,
		},
		BufferPool: &buffers{},
	}
}

// clientIPHeaders are where proxies and CDNs name the client.
var clientIPHeaders = []string{"X-Real-Ip", "True-Client-Ip", "X-Client-Ip", "Cf-Connecting-Ip", "Fastly-Client-Ip"}

const (
	bigBuffer   = 128 << 10 // a quarter less CPU time for a 100 KB response than with smallBuffer
	smallBuffer = 32 << 10
	bigBuffers  = 256 // in use at a time: slow downloads must not add up to gigabytes
)

// buffers recycles the proxy's copy buffers.
type buffers struct {
	inUse      atomic.Int32 // of the big ones
	big, small sync.Pool
}

func (b *buffers) Get() []byte {
	if b.inUse.Add(1) <= bigBuffers {
		if p, ok := b.big.Get().(*[bigBuffer]byte); ok {
			return p[:]
		}
		return make([]byte, bigBuffer)
	}
	b.inUse.Add(-1)
	if p, ok := b.small.Get().(*[smallBuffer]byte); ok {
		return p[:]
	}
	return make([]byte, smallBuffer)
}

func (b *buffers) Put(p []byte) {
	if len(p) == smallBuffer {
		b.small.Put((*[smallBuffer]byte)(p))
		return
	}
	b.big.Put((*[bigBuffer]byte)(p))
	b.inUse.Add(-1)
}

const nginx404 = "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n" +
	"<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"

// warnUntrusted says once when nginx passes on client addresses but connects from an
// address that is not trusted: then every visitor looks like nginx, one session.
func warnUntrusted(e *botnip.Engine, next http.Handler, out io.Writer) http.Handler {
	var once sync.Once
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header["X-Forwarded-For"] != nil && !e.TrustsPeer(r) {
			once.Do(func() {
				peer, _, _ := net.SplitHostPort(r.RemoteAddr)
				fmt.Fprintf(out, "botnip: warning: %s passes on client addresses but is not trusted, so all visitors look like one; add -trust-proxy %s\n", peer, peer)
			})
		}
		next.ServeHTTP(w, r)
	})
}

// sidecar stands in for the application next to nginx, which sends only bait paths.
func sidecar(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusNotFound)
	io.WriteString(w, nginx404)
}

// inspect probes the application before bait goes in front of it. It returns nil when
// nobody answers there, and an error for what must be fixed first.
func inspect(e *botnip.Engine, app http.Handler, target *url.URL) (*botnip.Probe, error) {
	address := target.Host
	if target.Port() == "" {
		address = net.JoinHostPort(target.Hostname(), target.Scheme)
	}
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "botnip: warning: the application is not reachable, so nothing was checked: %v\n", err)
		return nil, nil
	}
	conn.Close()
	p := e.Probe(app)
	if len(p.Occupied) > 0 {
		return nil, fmt.Errorf("the application already answers %s; choose another prefix with -mount", strings.Join(p.Occupied, ", "))
	}
	return &p, nil
}

// whyNot explains why bait does not fire in front of the probed application.
func whyNot(p *botnip.Probe, miss string) string {
	switch {
	case p.Unknown >= 500 || p.Unknown == http.StatusTooManyRequests:
		return fmt.Sprintf("the application answers with %d, so nothing was checked; start it first", p.Unknown)
	case p.Unknown/100 == 2:
		return fmt.Sprintf("the application answers unknown paths with %d and no page, so bait will not fire", p.Unknown)
	}
	return fmt.Sprintf("the application answers unknown paths with %d, so bait will not fire; add -miss %s,%d", p.Unknown, miss, p.Unknown)
}
