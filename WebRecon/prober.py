from __future__ import annotations

import re
import time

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
# Sending the bare marker instead reported every reflecting parameter as command
# injection, which is the same page you want reported as XSS.
_CMDI_PAYLOAD = ";echo WBRE$()CON7731"

# Template injection: multiply two numbers whose product will not appear by chance.
# "{{7*7}}" looking for "49" matched prices, ids, dates and CSS on almost any page.
_SSTI_A, _SSTI_B = 1337, 7331
_SSTI_PAYLOAD = f"{{{{{_SSTI_A}*{_SSTI_B}}}}}"
_SSTI_HIT = str(_SSTI_A * _SSTI_B)


def _get(session: requests.Session, url: str, timeout: float, max_bytes: int) -> str:
    try:
        resp = session.get(url, timeout=timeout, verify=False, allow_redirects=True)
        raw = resp.content[:max_bytes]
        return raw.decode(resp.encoding or "utf-8", errors="replace").lower()
    except requests.RequestException:
        return ""


def _inject(target: str, param: str, value: str) -> str:
    from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
    p = urlparse(target)
    qs = parse_qs(p.query, keep_blank_values=True)
    qs[param] = [value]
    new_query = urlencode(qs, doseq=True)
    return urlunparse((p.scheme, p.netloc, p.path, p.params, new_query, ""))


def _new_hits(text: str, baseline: str, needles) -> list[str]:
    """Needles present with the payload and absent from the baseline body."""
    return [n for n in needles if n.lower() in text and n.lower() not in baseline]


def probe_page(
    page: PageResult,
    session: requests.Session,
    timeout: float,
    max_bytes: int,
    delay: float,
) -> list[EndpointSignal]:
    confirmed: list[EndpointSignal] = []

    for param in page.params:
        if delay:
            time.sleep(delay)

        # Baseline: the same parameter with a harmless value.
        baseline = _get(session, _inject(page.url, param, _BASE_VALUE), timeout, max_bytes)

        def probe(value: str) -> str:
            if delay:
                time.sleep(delay)
            url = _inject(page.url, param, value)
            return url

        # LFI probe
        url = probe("../../etc/passwd")
        text = _get(session, url, timeout, max_bytes)
        hits = _new_hits(text, baseline, _LFI_HITS)
        if hits:
            confirmed.append(EndpointSignal(
                url=url, method="GET", source="probe",
                vector="LFI", weight=10,
                detail=f"CONFIRMED: ?{param}=../../etc/passwd returned {hits[0]!r} (not in baseline)",
            ))
            continue  # no need to probe further on this param

        # SQLi probe
        url = probe("1'")
        text = _get(session, url, timeout, max_bytes)
        hits = _new_hits(text, baseline, _SQL_ERRORS)
        if hits:
            confirmed.append(EndpointSignal(
                url=url, method="GET", source="probe",
                vector="SQLI", weight=10,
                detail=f"CONFIRMED: ?{param}=1' triggered a new SQL error ({hits[0][:40]})",
            ))
            continue

        # CMDI probe — our marker only
        url = probe(_CMDI_PAYLOAD)
        text = _get(session, url, timeout, max_bytes)
        if _new_hits(text, baseline, [_MARKER]):
            confirmed.append(EndpointSignal(
                url=url, method="GET", source="probe",
                vector="CMDI", weight=10,
                detail=f"CONFIRMED: ?{param}={_CMDI_PAYLOAD} echoed the marker back",
            ))
            continue

        # SSTI probe — the arithmetic has to be evaluated
        url = probe(_SSTI_PAYLOAD)
        text = _get(session, url, timeout, max_bytes)
        if _new_hits(text, baseline, [_SSTI_HIT]):
            confirmed.append(EndpointSignal(
                url=url, method="GET", source="probe",
                vector="SSTI", weight=10,
                detail=f"CONFIRMED: ?{param}={_SSTI_PAYLOAD} evaluated to {_SSTI_HIT}",
            ))
            continue

        # XSS reflection probe
        url = probe(_MARKER)
        text = _get(session, url, timeout, max_bytes)
        if _new_hits(text, baseline, [_MARKER]):
            confirmed.append(EndpointSignal(
                url=url, method="GET", source="probe",
                vector="XSS", weight=5,
                detail=f"?{param}={_MARKER} reflected unmodified in the response",
            ))

    return confirmed
