// Command botnip puts bait in front of a web application and checks vulnerability
// reports against it.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/Arastaci/botnip"
)

const usage = `usage: botnip <command> [flags]

  run      serve bait, as a proxy in front of the application or next to nginx
  nginx    print the nginx configuration that sends refused requests to "run"
  verify   check whether a vulnerability report is built on bait
  stats    show what each visitor did and what it cost them
  version  show the release and commit this binary was built from

"botnip <command> -h" lists the flags of a command.
`

func main() {
	commands := map[string]func(args []string) (int, error){"run": run, "nginx": nginx, "verify": verify, "stats": stats, "version": version}
	if len(os.Args) < 2 || commands[os.Args[1]] == nil {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	code, err := commands[os.Args[1]](os.Args[2:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "botnip:", err)
	}
	os.Exit(code)
}

// version prints the release, commit and Go version a binary was built from: reports
// made by one release verify with any later one, so the operator must know which ran.
func version(args []string) (int, error) {
	flag.NewFlagSet("version", flag.ExitOnError).Parse(args)
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return 1, errors.New("this binary carries no build information")
	}
	line := "botnip " + info.Main.Version
	settings := map[string]string{}
	for _, s := range info.Settings {
		settings[s.Key] = s.Value
	}
	if commit := settings["vcs.revision"]; commit != "" {
		line += ", commit " + commit[:min(len(commit), 12)]
		if settings["vcs.modified"] == "true" {
			line += " with local changes"
		}
	}
	fmt.Println(line + ", " + info.GoVersion)
	return 0, nil
}

// deployment holds the flags that every command must be given alike: they decide what
// the bait looks like and which reports it can recognize.
type deployment struct {
	secretFile, mount, disable string
}

func (d *deployment) flags(fs *flag.FlagSet) {
	fs.StringVar(&d.secretFile, "secret-file", "botnip.key", "`file` with the deployment secret; keep it, reports are verified with it")
	fs.StringVar(&d.mount, "mount", "", "path `prefix` of the bait API (default: derived from the secret)")
	fs.StringVar(&d.disable, "disable", "", "comma-separated bait `families` to leave out")
}

// options reads the secret. create makes a new one if the file does not exist.
func (d *deployment) options(create bool) (botnip.Options, error) {
	b, err := os.ReadFile(d.secretFile)
	if errors.Is(err, fs.ErrNotExist) && create {
		b, err = createSecret(d.secretFile)
	}
	if err != nil {
		return botnip.Options{}, fmt.Errorf("secret file: %w", err)
	}
	secret, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return botnip.Options{}, fmt.Errorf("secret file %s: want 64 hex digits", d.secretFile)
	}
	return botnip.Options{Secret: secret, Mount: d.mount, Disable: split(d.disable)}, nil
}

func createSecret(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	secret := make([]byte, 32)
	rand.Read(secret)
	text := hex.AppendEncode(nil, secret)
	_, err = f.Write(append(text, '\n'))
	return text, errors.Join(err, f.Close())
}

// split cuts a comma-separated flag into its non-empty parts.
func split(s string) []string {
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func parsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range split(s) {
		p, err := netip.ParsePrefix(part)
		if err != nil {
			ip, ipErr := netip.ParseAddr(part)
			if ipErr != nil {
				return nil, fmt.Errorf("%q is neither an address nor a network like 10.0.0.0/8", part)
			}
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func parseStatuses(s string) ([]int, error) {
	var out []int
	for _, part := range split(s) {
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("%q is not an HTTP status", part)
		}
		out = append(out, n)
	}
	return out, nil
}
