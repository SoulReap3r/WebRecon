# WebRecon

Crawl a web app, score which attack vector is worth your time, and print the next
command for each. Python 3 plus `requests`. Enumeration and light confirmation only.

```bash
python3 -m WebRecon -t http://TARGET/ --wizard      # guided menu
python3 -m WebRecon -t http://TARGET/ --mode quick  # passive crawl + fingerprint
python3 -m WebRecon -t http://TARGET/ --mode active # + probes that confirm a vector
python3 -m WebRecon -t http://TARGET/ --exam        # top vectors + what to run next
```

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
| `quick` | Crawl linked pages, read headers and forms, fingerprint the stack | passive |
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
| XSS | The marker reflected unmodified |

The command injection marker is split by a shell construct that collapses to
nothing, so a shell has to have run for it to come back. A parameter that only
reflects its input returns the payload verbatim and is reported as XSS, which is
what it is.

`HIGH` also needs a probe behind it. Score on its own comes from parameter names,
paths and headers, so in `quick` mode nothing reaches HIGH, by design.

Earlier versions counted `root`, `www-data` and `uid=` as command injection, and
the string `49` as template injection. Both fire on ordinary pages, scored 10, and
pushed a vector you do not have to the top of the list. That is why the baseline
is there.

## Exam notes

- No automated exploitation tooling is suggested anywhere. The SQLi and command
  injection steps are manual by design, because the automated ones are off-limits.
  Keep it that way.
- `active` and `full` modes do inject. They send a traversal string, a quote, a
  marker echo, a template expression and a reflection marker to every GET
  parameter they found. Keep the target in scope and the page count sensible.
- The probes read GET query parameters only. Forms are scored from their fields
  but not probed, so a POST-only parameter needs testing by hand.

## Install

```bash
pip install -r requirements.txt
python3 -m WebRecon -t http://TARGET/ --wizard
```
