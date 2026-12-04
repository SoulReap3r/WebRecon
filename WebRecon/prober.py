from __future__ import annotations

import time
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse

import requests

from .models import PageResult, EndpointSignal

# Unique marker used to detect reflection and command execution.
_MARKER = "WBRECON7731"

# A harmless value sent first, to learn what the page says when nothing is wrong.
# Every confirmation below must appear with the payload AND be absent from this
# baseline body. Without that guard, a page that merely contains the word "root",
# or echoes its own input, reports a confirmed finding that is not there.
_BASE_VALUE = "wbrbaseline0"

# SQL error strings
_SQL_ERRORS = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "pg_query",
    "sqlite3.operationalerror",
    "ora-01756",
    "microsoft ole db provider for sql",
    "odbc sql server driver",
    "syntax error or access violation",
]

# LFI confirmation strings: file content that cannot be mistaken for page text
_LFI_HITS = ["root:x:0:0:", "[boot loader]", "[fonts]", "/bin/bash", "/bin/sh"]

# Command injection is confirmed by our own marker coming back, and nothing else.
# "root", "www-data" and "uid=" used to count here; they occur in ordinary pages
# and in query strings, and each false hit scored 10 and topped the vector list.
#
# The marker is split by a shell construct that collapses to nothing, so a shell
# has to have run for the marker to appear. A parameter that merely reflects its
# input echoes the payload back verbatim, keeps the $() in it, and does not match.
_CMDI_PAYLOAD = ";echo WBRE$()CON7731"

# Template injection: multiply two numbers whose product will not appear by chance.
# "{{7*7}}" looking for "49" matched prices, ids, dates and CSS on almost any page.
_SSTI_A, _SSTI_B = 1337, 7331
_SSTI_PAYLOAD = f"{{{{{_SSTI_A}*{_SSTI_B}}}}}"
_SSTI_HIT = str(_SSTI_A * _SSTI_B)

# Form field types that take text and are worth probing. Everything else
# (submit, file, checkbox, radio, hidden) is left alone.
_TEXT_TYPES = {"text", "search", "email", "url", "tel", "password", "number", "textarea", "select", ""}
_FILL = {"email": "wbr@example.invalid", "url": "http://example.invalid/", "number": "1", "tel": "1"}


def _get(session: requests.Session, url: str, timeout: float, max_bytes: int) -> str:
    try:
        resp = session.get(url, timeout=timeout, verify=False, allow_redirects=True)
        raw = resp.content[:max_bytes]
        return raw.decode(resp.encoding or "utf-8", errors="replace").lower()
    except requests.RequestException:
        return ""


def _send_form(session, url: str, method: str, data: dict, timeout: float, max_bytes: int) -> str:
    try:
        if method == "POST":
            resp = session.post(url, data=data, timeout=timeout, verify=False, allow_redirects=True)
        else:
            resp = session.get(url, params=data, timeout=timeout, verify=False, allow_redirects=True)
        raw = resp.content[:max_bytes]
        return raw.decode(resp.encoding or "utf-8", errors="replace").lower()
    except requests.RequestException:
        return ""


def _inject(target: str, param: str, value: str) -> str:
    p = urlparse(target)
    qs = parse_qs(p.query, keep_blank_values=True)
    qs[param] = [value]
    new_query = urlencode(qs, doseq=True)
    return urlunparse((p.scheme, p.netloc, p.path, p.params, new_query, ""))


def _new_hits(text: str, baseline: str, needles) -> list[str]:
    """Needles present with the payload and absent from the baseline body."""
    return [n for n in needles if n.lower() in text and n.lower() not in baseline]


def _run_probes(send, baseline: str, where: str, url: str, method: str) -> list[EndpointSignal]:
    """The one evidence engine. `send(value)` puts the value into the parameter
    or field under test and returns the lowercased body. `where` names it."""
    out: list[EndpointSignal] = []

    def sig(vector, weight, detail):
        out.append(EndpointSignal(url=url, method=method, source="probe",
                                  vector=vector, weight=weight, detail=detail))

    text = send("../../etc/passwd")
    hits = _new_hits(text, baseline, _LFI_HITS)
    if hits:
        sig("LFI", 10, f"CONFIRMED: {where}=../../etc/passwd returned {hits[0]!r} (not in baseline)")
        return out

    text = send("1'")
    hits = _new_hits(text, baseline, _SQL_ERRORS)
    if hits:
        sig("SQLI", 10, f"CONFIRMED: {where}=1' triggered a new SQL error ({hits[0][:40]})")
        return out

    text = send(_CMDI_PAYLOAD)
    if _new_hits(text, baseline, [_MARKER]):
        sig("CMDI", 10, f"CONFIRMED: {where}={_CMDI_PAYLOAD} echoed the marker back")
        return out

    text = send(_SSTI_PAYLOAD)
    if _new_hits(text, baseline, [_SSTI_HIT]):
        sig("SSTI", 10, f"CONFIRMED: {where}={_SSTI_PAYLOAD} evaluated to {_SSTI_HIT}")
        return out

    text = send(_MARKER)
    if _new_hits(text, baseline, [_MARKER]):
        sig("XSS", 5, f"{where}={_MARKER} reflected unmodified in the response")
    return out


def probe_page(
    page: PageResult,
    session: requests.Session,
    timeout: float,
    max_bytes: int,
    delay: float,
) -> list[EndpointSignal]:
    """GET query parameters: one baseline per parameter, then the probe set."""
    confirmed: list[EndpointSignal] = []
    for param in page.params:
        if delay:
            time.sleep(delay)
        baseline = _get(session, _inject(page.url, param, _BASE_VALUE), timeout, max_bytes)

        def send(value, _p=param):
            if delay:
                time.sleep(delay)
            return _get(session, _inject(page.url, _p, value), timeout, max_bytes)

        confirmed.extend(_run_probes(send, baseline, f"?{param}", page.url, "GET"))
    return confirmed


def _form_key(action: str, method: str, fields: list[dict]) -> tuple:
    return (action, method, tuple(sorted(f.get("name", "") for f in fields)))


def probe_forms(
    pages: list[PageResult],
    session: requests.Session,
    timeout: float,
    max_bytes: int,
    delay: float,
) -> list[EndpointSignal]:
    """Forms: the same probe set, submitted the way the form submits.

    The crawler has always collected forms and scored their field names, but
    nothing ever sent one. Login, search, upload and contact forms are POST,
    so most of an exam app's attack surface was never probed. A form that
    appears on every page (a header search box) is probed once.
    """
    confirmed: list[EndpointSignal] = []
    seen: set[tuple] = set()
    for page in pages:
        for form in page.forms:
            fields = [f for f in form.get("fields", []) if f.get("name")]
            if not fields:
                continue
            method = (form.get("method") or "GET").upper()
            if method not in ("GET", "POST"):
                method = "GET"
            action = urljoin(page.url, form.get("action") or page.url)
            key = _form_key(action, method, fields)
            if key in seen:
                continue
            seen.add(key)

            # Fill every field with something harmless, then probe the text ones.
            base_data = {}
            for f in fields:
                t = (f.get("type") or "").lower()
                base_data[f["name"]] = _FILL.get(t, _BASE_VALUE)
            if delay:
                time.sleep(delay)
            baseline = _send_form(session, action, method, base_data, timeout, max_bytes)

            for f in fields:
                t = (f.get("type") or "").lower()
                if t not in _TEXT_TYPES:
                    continue
                name = f["name"]

                def send(value, _n=name):
                    if delay:
                        time.sleep(delay)
                    data = dict(base_data)
                    data[_n] = value
                    return _send_form(session, action, method, data, timeout, max_bytes)

                confirmed.extend(_run_probes(send, baseline, f"{method} form field '{name}'", action, method))
    return confirmed
