# WebRecon

Crawl a web app, score which attack vector is worth your time, and print the next
command for each. Python 3 plus `requests`. Enumeration and light confirmation only.

```bash
python3 -m WebRecon -t http://TARGET/ --wizard      # guided menu
python3 -m WebRecon -t http://TARGET/ --mode quick  # passive crawl + fingerprint
python3 -m WebRecon -t http://TARGET/ --mode active # + probes that confirm a vector
python3 -m WebRecon -t http://TARGET/ --exam        # top vectors + what to run next
```

Reports: `--json-output box.json` for the machine-readable one, `--md-output
box.md` for notes you can paste.

## Where it sits

WebRecon decides *which* hole to work. It does not work the hole.

```
nmap / searchmap  ->  WebRecon  ->  the tool for the vector it found
                         |
                         +-- LFI    ->  LFIRecon
                         +-- others ->  the commands it prints
```

`-t` takes what you would type: `192.168.1.10`, `192.168.1.10:8080` or a full URL.
A bare host is read as `http://`, and `https://` is tried when that does not answer.
If nothing answers at all, WebRecon says so and exits 1. "No signals" only ever
means the pages were fetched and nothing in them scored.

## Scan modes

| Mode | What it does | Requests |
|---|---|---|
| `quick` | Crawl links, form actions and iframes, plus robots.txt and sitemap.xml paths; read headers and forms; fingerprint the stack | passive |
| `active` | Plus one probe set per GET parameter to confirm a vector | injects |
| `full` | Plus JavaScript endpoint extraction and path discovery | injects |

## Vectors it scores

LFI, file upload, SQLi, command injection, XXE, IDOR, XSS, HTTP verb tampering,
broken auth, SSRF, SSTI. Scored from parameter names, URL paths, response headers
and form fields, then raised to CONFIRMED weight by an active probe.

## How a confirmation is decided

Every probe takes a **baseline first**: the same parameter with a harmless value.
A finding is only reported when the evidence appears with the payload *and* is
absent from that baseline body.

| Vector | Confirmed by |
|---|---|
| LFI | `/etc/passwd` or Windows file content, not present in the baseline |
| SQLi | A database error string the baseline did not have |
| CMDi | Our own marker echoed back, nothing else |
| SSTI | `{{1337*7331}}` evaluating to `9801547` |
| XSS | The marker reflected unmodified, and where it landed |

The command injection marker is split by a shell construct that collapses to
nothing, so a shell has to have run for it to come back. A parameter that only
reflects its input returns the payload verbatim and is reported as XSS, which is
what it is.

A quote that turns a working page into an HTTP 500 is reported as a SQLi lead
rather than a confirmation: no error text, so it is the strongest thing a quote
can tell you on its own. Reflection says whether the marker landed in page text,
in an attribute value or inside a `<script>` block, and scores a little higher
for the last two.

`HIGH` needs a *confirmed* probe behind it, not just any probe. Score on its own comes from parameter names,
paths and headers, so in `quick` mode nothing reaches HIGH, by design.

Earlier versions counted `root`, `www-data` and `uid=` as command injection, and
the string `49` as template injection. Both fire on ordinary pages, scored 10, and
pushed a vector you do not have to the top of the list. That is why the baseline
is there.

The path scan (`full`) first asks for a path that cannot exist and remembers
what the server says. Paths that answer the same way are dropped. On a site that
returns 200 for everything this took the scan from 51 phantom findings to 0.

Each observation scores once. Twelve pages with the same `?id=` parameter used to
give IDOR a score of 24 from one weak idea repeated; it now scores 2, and the
signal says "(on 12 pages)".

Redirects are followed one hop at a time. A redirect that stays on the same host
(http to https, another port) is followed and reported. A redirect to a different
host stops the scan and names the host, because on the exam that is a vhost name
you need to put in `/etc/hosts` and pass with `-t`. Pages that leave the target
mid-crawl are dropped.

## Tests

```bash
python3 tests/run_corpus.py          # needs php on PATH; everything runs on 127.0.0.1
python3 tests/run_corpus.py reflect  # one fixture
python3 tests/run_corpus.py -v forms # and keep WebRecon's own output
```

`tests/fixtures/` holds eight small PHP apps, each modelling a way real pages fool
a scanner: pages that contain `root` or `49` without being vulnerable, parameters
that reflect their input, a login form with a database error, a form that only
pretends to run a command, a site that answers 200 to every path. `expect.json`
in each says what must and must not be reported. Eight fixtures, 84 checks. Nothing in the
fixtures runs a shell; command execution is simulated by string handling.

One baseline per page, not per parameter: every parameter is set to the harmless
value once, then each probe changes exactly one of them. The comparison is
cleaner (baseline and probe differ in one parameter and nothing else) and a page
with six parameters costs five fewer requests.

## Exam notes

- No automated exploitation tooling is suggested anywhere. The SQLi and command
  injection steps are manual by design, because the automated ones are off-limits.
  Keep it that way.
- `active` and `full` modes do inject. They send a traversal string, a quote, a
  marker echo, a template expression and a reflection marker to every GET
  parameter they found. Keep the target in scope and the page count sensible.
- Forms are probed too, submitted the way the form submits (GET or POST), one
  baseline per form, text fields only. A form that appears on every page is
  probed once. File inputs are left alone.

## Install

```bash
pip install -r requirements.txt
python3 -m WebRecon -t http://TARGET/ --wizard
```
