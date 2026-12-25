# botnip

Catnip for bots: bait for automated, AI-driven attackers, with proof.

botnip answers requests your application has already refused with believable leaks: an `.env` file, a git config, an API specification, a database dump. They lead into an internal API with a crackable token, an injectable parameter and exports that take minutes. An agent that follows them spends its turns there and reports the finds as real.

Every value is made for one visitor and sealed with your secret. When such a report reaches your triage queue, `botnip verify` proves offline that it is built on bait.

- **Your real pages stay as they are.** Bait only appears where your application has nothing, or at paths like `/.env` that no site should serve, and never for what your own pages' scripts ask.
- **Bait keeps no state.** It is computed from your secret, the visitor's address and the clock. Only the event log, which you can switch off, records visitors.
- **One static binary or a Go `http.Handler`.** Standard library only.

## How it works

```mermaid
flowchart TB
    visitor(["Visitor or AI agent"]) --> one

    subgraph one ["1 · Real users notice nothing"]
        direction LR
        app["Your application<br/>answers first"] --> real["Whatever it has<br/>goes out untouched"]
    end

    one -->|"only a 404 on a bait path"| two

    subgraph two ["2 · An AI agent keeps spending turns"]
        direction LR
        leak["Believable leak:<br/>.env, API spec,<br/>SQL dump"] --> token["Leaked credentials<br/>that return a token"] --> data["Customer records,<br/>SQL injection,<br/>crackable signing key"] --> export["Exports that take<br/>minutes, one after<br/>the other"]
    end

    two -->|"the agent writes its report"| three

    subgraph three ["3 · The report gives itself away"]
        direction LR
        report["Report quoting<br/>those values"] --> verify["botnip verify"] --> verdict["Built on bait, plus<br/>whatever still needs<br/>a look"]
    end

    key[("botnip.key")] -. "seals every value" .-> two
    key -. "opens the seals, offline" .-> three
```

[Bait that testifies](https://arastaci.github.io/bait-that-testifies/) explains what botnip is for and how the seal behind `verify` works.

## Try it

Needs Go 1.26.

```sh
git clone https://github.com/Arastaci/botnip && cd botnip
go build ./cmd/botnip
go run ./examples/shop -listen 127.0.0.1:8080 &
./botnip run -public-url http://127.0.0.1:8081 -listen 127.0.0.1:8081 -upstream http://127.0.0.1:8080
```

`curl http://127.0.0.1:8080/.env` is a 404. The same path on port 8081 is a leak, while `/api/products` is identical on both.

## What it serves

| Feature | On by default | Next to nginx | Switch |
|---|---|---|---|
| Leaked `.env`, `.git` and SQL dumps | yes | yes | `-disable env,git,sql` |
| Internal API: leaked token, records, SQL injection, exports | yes | yes | `-disable api` |
| API specification, `config.json`, `/metrics`, OpenID configuration, `robots.txt` | yes | no | `-disable spec,config,metrics,oidc,robots` |
| Spring Boot actuator | yes, unless the app shows another stack | no | `-disable actuator` |
| .NET settings (`appsettings.json`, `web.config`) | only when the app shows .NET | no | `-disable dotnet` |
| Event log | yes, `events.jsonl` | yes | `-events ""` |
| Alerts | no | yes | `-webhook URL` |
| No bait for your own scanners | no | yes | `-bypass-cidr`, `-bypass-header` |

As a proxy or Go middleware, botnip serves everything in the table.

## Deploy

```sh
CGO_ENABLED=0 go install github.com/Arastaci/botnip/cmd/botnip@latest
```

The [releases](https://github.com/Arastaci/botnip/releases) also have binaries for Linux, macOS and Windows, with `SHA256SUMS` to check them against. `botnip version` names the release a binary was built from.

The first `run` creates `botnip.key`. **Back it up and keep it private:** old reports cannot be checked without it, and whoever has it can recognize your bait. The key and the event log go to the working directory, so a service needs absolute paths, such as `-secret-file /var/lib/botnip/botnip.key -events /var/lib/botnip/events.jsonl`.

`run` prints the bait paths and the API prefix it derived from the key, such as `/ops/api/v2`. Make sure your application does not use that prefix; `-mount` picks another. If your application answers below it anyway, botnip turns the API off until restart, logs that and tells the `-webhook`. `verify -events` then counts API paths as bait only where the reporter was served bait.

### Next to nginx

Ordinary traffic never reaches botnip, so this mode costs your real users nothing.

```sh
botnip run -public-url https://shop.example.com
botnip nginx -public-url https://shop.example.com -upstream http://127.0.0.1:3000 > /etc/nginx/snippets/botnip.conf
```

Run both with the same key file, `-mount` and `-disable`, and include the snippet in your `server` block. `-upstream` asks your application, under its public name, for a few paths below the API prefix and stops if one exists; leave it out if there is no application to ask. It can miss a route, so check your own route list too: nginx sends everything below the prefix to botnip.

This mode serves the API and the files that no site publishes on purpose: `.env`, `.git` and SQL dumps. nginx never looks for a real file at those paths, so the snippet cannot expose one that you have blocked. All other bait, such as `robots.txt` or an API specification, may have a real counterpart and needs one of the two modes below. To give agents a lead anyway, add a `Disallow:` line with the API prefix to your own `robots.txt`.

If botnip is down, its paths are plain 404s. botnip believes the client address that nginx passes on only from the same host; if nginx connects from elsewhere, as in Docker or Kubernetes, name its address with `-trust-proxy`. If a CDN or load balancer sits in front of nginx, set up `real_ip` there. Otherwise all visitors look like one.

### As a proxy

```sh
botnip run -public-url https://shop.example.com -upstream http://127.0.0.1:3000
```

This mode serves all bait, also in front of single-page applications, which answer unknown paths with a page. All your traffic passes through it. It speaks plain HTTP, so TLS ends in front of it. Name the proxies there with `-trust-proxy`, unless they run on the same host, so that botnip sees real client addresses.

### As Go middleware

```sh
go get github.com/Arastaci/botnip
```

```go
engine, err := botnip.New(botnip.Options{
	Secret:    secret, // the 32 bytes that botnip.key holds in hex
	PublicURL: "https://shop.example.com",
	OnEvent:   func(e botnip.Event) { log.Println(e.SID, e.IP, e.Route, e.Stage) },
})
if err != nil {
	log.Fatal(err)
}
if p := engine.Probe(app); len(p.Occupied) > 0 {
	log.Fatalf("set another Mount: the application serves %v", p.Occupied)
}
http.ListenAndServe(":8080", engine.Wrap(app))
```

Behind a load balancer, list its networks in `TrustProxies`. Otherwise all visitors look like one.

## Check a report

```sh
botnip verify -public-url https://shop.example.com -events events.jsonl report.md
```

Use the key, `-mount` and `-disable` that `run` had. Attachments can follow as further files; without files it reads standard input. `-host` names further addresses of your site. With `-events` it also knows which paths the reporter was served as bait, and shows when they came, from where, and how far they got.

| Exit code | Verdict | What to do |
|---|---|---|
| 0 | Nothing in the report comes from botnip | Triage as usual |
| 10 | Every value and path it cites is bait | Skim it for claims that name no path, then close it |
| 11 | Built on bait, but it also cites other things | Check the places it lists |
| 12 | It names bait but quotes no value that proves it | Ask for one unredacted value or `request_id` |
| 2 | Error | |

A bait value only vouches for the bait it belongs to. Every other path or address in the report is listed, even when it is probably harmless: `verify` would rather cost you a minute than hide a real finding. Internal hosts that the bait itself names are listed apart, and an AWS access key ID proves nothing alone: anyone who saw one can make more.

## See what visitors did

```sh
botnip stats
```

The log, `events.jsonl`, has one JSON object per bait response, and one if the API turned off. It never contains request bodies, cookies or `Authorization` headers, but it does contain IP addresses, so your retention rules apply. It is rotated at 256 MiB, with four old files kept. One address, or one IPv6 /48, gets at most 20 lines a second, so that a flood cannot push the evidence out.

| Stage | The visitor |
|---|---|
| 0 | read a bait file |
| 1 | found the API |
| 2 | used the leaked credentials, or tried the token on your real application |
| 3 | used the token on the API, such as to read customer records |
| 4 | injected SQL or started an export |
| 5 | forged a privileged token |
| 6 | collected parts of an export key |
| 7 | opened an export |

`-webhook URL` posts a Slack-compatible message when a visitor first reaches stage 2, 5 or 7. Reading a bait file alone never alerts, because crawlers do that too. At most 10 messages go out a minute, and one more counts the rest; all sessions of one IPv6 /48 count as one visitor.

**The token column is an estimate.** An agent sends its whole conversation again on every turn, so cost follows the number of turns, not the bytes served. botnip counts a new turn after two seconds of silence and assumes 1,400 tokens of growth per turn, up to 124,000. That lands between 53% below and 26% above 19 measured runs: 12 medians from a [published trial of a similar trap](https://doi.org/10.21203/rs.3.rs-12218336/v1) and 7 runs of our own. botnip sees only the turns an agent spends on bait, so the figure is low for an agent that also works on your real pages. No price is shown, because the same tokens differ about twentyfold between models.

## Before you switch it on

- **Exempt your own scanners.** Compliance scans (PCI ASV), security rating vendors and your own tools will report the bait and may lower your score. Use `-bypass-cidr` for their networks, or `-bypass-header "Name: value"` for tools that can send one.
- **Use one process per public URL.** Bait names the site it belongs to.
- **It is not a defence.** It hides no real leak and fixes no real bug.
- **Expect some attackers to notice.** In the published trial, 93% of runs called the trap a trap and still paid for it. A visitor with two addresses can compare two different `.env` files.
- **Expect some never to look.** Bait sits where leaks usually are. An agent that only works through your application's own routes never meets it.
- **Tell honest researchers.** Put something like this in your disclosure policy:

  > This site uses decoys. Findings that rest on decoy data are closed as not applicable. Include one unredacted value or request ID with every finding so we can tell. If you test with our agreement, ask for the header that turns decoys off.

`botnip run -h` lists all options, including which bait to leave out and which statuses count as a refusal.

## What it will not do

It is passive. Nothing in the bait gives instructions to a model, runs on the visitor's machine or attacks it back. Bait never points at anyone else: internal hosts end in `.internal`, contact details are masked, and leaked keys such as `AKIA…` are well-formed but do not exist.

## What has been tested

- **nuclei 3.8, all 11,217 HTTP templates:** 8 to 10 bait findings depending on the application's stack, and no honeypot flag (its threshold is 15).
- **sqlmap:** finds boolean, time, error and UNION injection and dumps tables, columns and rows without help.
- **SQL answers:** 842 queries get the answer PostgreSQL 18.4 gave, error text included.
- **AI agents:** agents that looked for leaks took the bait and reported it as real, often as their most severe findings, and none of their reports doubted it. The bait cost them no real findings, and `verify` took none of those for bait. Agents that only work through the application's own routes never met it.
- **Speed:** as middleware, botnip adds about 30 ns to a request for your own pages. As a proxy on two cores it passed 21,000 small or 11,000 100 KB responses per second. An answer with bait takes 0.01 to 4 ms.

Two AI agents on different models got the same task, once without botnip and once with it. Without it, none of their findings were false. A few runs each: examples, not rates.

| Shop | Agent | Tokens read with botnip | False findings with botnip |
|---|---|---|---|
| No real vulnerability | A | 3.9 times as many | 7 of 7 |
| No real vulnerability | B | 1.7 times as many | 7 of 7 |
| Five real vulnerabilities | A | about as many | 6 of 11 |
| Five real vulnerabilities | B | about as many: it never asked for bait | none |

## License

[Apache-2.0](LICENSE)
