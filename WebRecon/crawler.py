from __future__ import annotations

import re
import time
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

try:
    from bs4 import BeautifulSoup
    _BS4 = True
except ImportError:
    _BS4 = False

from .models import PageResult


def _same_origin(base: str, url: str) -> bool:
    b = urlparse(base)
    u = urlparse(url)
    return b.scheme == u.scheme and b.netloc == u.netloc


def _normalise(url: str) -> str:
    p = urlparse(url)
    # drop fragment, sort query params for deduplication
    qs = parse_qs(p.query, keep_blank_values=True)
    sorted_query = urlencode(sorted(qs.items()), doseq=True)
    return urlunparse((p.scheme, p.netloc, p.path, p.params, sorted_query, ""))


def _extract_forms(soup) -> list[dict]:
    forms = []
    for form in soup.find_all("form"):
        fields = []
        for inp in form.find_all(["input", "textarea", "select"]):
            fields.append({
                "name": inp.get("name", ""),
                "type": inp.get("type", "text"),
            })
        forms.append({
            "action": form.get("action", ""),
            "method": (form.get("method", "GET")).upper(),
            "fields": fields,
        })
    return forms


def _extract_links(soup, base_url: str) -> tuple[list[str], list[str]]:
    """Same-origin URLs worth visiting, and the scripts the page loads.

    Only <a href> used to count. Form actions and iframes are pages too, and the
    JS module could never find a script because no anchor ends in .js.
    """
    links: list[str] = []
    scripts: list[str] = []

    def keep(raw: str, into: list[str]) -> None:
        raw = (raw or "").strip()
        if not raw or raw.startswith(("mailto:", "javascript:", "#", "data:")):
            return
        abs_url = urljoin(base_url, raw)
        if _same_origin(base_url, abs_url) and abs_url not in into:
            into.append(abs_url)

    for tag in soup.find_all("a", href=True):
        keep(tag["href"], links)
    for tag in soup.find_all("form"):
        keep(tag.get("action") or base_url, links)
    for tag in soup.find_all("iframe", src=True):
        keep(tag["src"], links)
    for tag in soup.find_all("script", src=True):
        keep(tag["src"], scripts)
    return links, scripts


def _seed_urls(session: requests.Session, start_url: str, timeout: float) -> list[str]:
    """Paths the site itself advertises: robots.txt Disallow lines and sitemap <loc>s."""
    p = urlparse(start_url)
    origin = f"{p.scheme}://{p.netloc}"
    found: list[str] = []
    try:
        r = session.get(origin + "/robots.txt", timeout=timeout, verify=False)
        if r.ok and "text" in r.headers.get("content-type", "text"):
            for line in r.text.splitlines()[:200]:
                m = re.match(r"^\s*(?:dis)?allow\s*:\s*(\S+)", line, re.I)
                if m and m.group(1) not in ("/", "*"):
                    found.append(urljoin(origin + "/", m.group(1).replace("*", "")))
    except requests.RequestException:
        pass
    try:
        r = session.get(origin + "/sitemap.xml", timeout=timeout, verify=False)
        if r.ok:
            for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", r.text)[:200]:
                if _same_origin(start_url, loc):
                    found.append(loc)
    except requests.RequestException:
        pass
    return found


def _extract_params(url: str) -> list[str]:
    return list(parse_qs(urlparse(url).query).keys())


def normalise_target(target: str) -> str:
    """Accept what people actually type: a bare IP, a host:port, a full URL.

    `webrecon -t 192.168.1.10` used to reach requests with no scheme, raise
    MissingSchema, get swallowed with every other request error, and report
    "0 pages crawled / no significant signals found" — which reads like a clean
    result when in fact nothing was ever sent.
    """
    t = (target or "").strip()
    if not t:
        return t
    if not re.match(r"^[a-z][a-z0-9+.-]*://", t, re.I):
        t = "http://" + t
    parsed = urlparse(t)
    if not parsed.path:
        t += "/"
    return t


def _host(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def preflight(session: requests.Session, target: str, timeout: float) -> tuple[str, str, str]:
    """Resolve the target to a URL that answers. Returns (url, problem, note).

    Tries https when plain http does not answer, so a bare host works either way.
    A non-empty problem means nothing was tested and the caller must say so.

    Redirects used to be followed silently everywhere, so a target that bounced
    to another hostname was crawled there with no warning, against the wrong
    box. Now: a redirect that stays on the same host (http to https, another
    port) is followed and reported in `note`; a redirect to a different host is
    a problem, because on the exam that host is a vhost name you have to put in
    /etc/hosts and pass explicitly.
    """
    urls = [normalise_target(target)]
    if urls[0].lower().startswith("http://"):
        urls.append("https://" + urls[0][len("http://"):])
    problems: list[str] = []
    for url in urls:
        # Follow redirects one hop at a time. Letting requests follow them hid
        # the off-host case entirely: the vhost name failed to resolve, and the
        # report said "hostname does not resolve" instead of naming the host.
        cur, hops = url, 0
        try:
            while True:
                resp = session.get(cur, timeout=timeout, verify=False, allow_redirects=False, stream=True)
                loc = resp.headers.get("location", "")
                resp.close()
                if resp.status_code not in (301, 302, 303, 307, 308) or not loc:
                    break
                nxt = urljoin(cur, loc)
                if _host(nxt) != _host(url):
                    p = urlparse(nxt)
                    other = f"{p.scheme}://{p.netloc}/"
                    return url, (f"{url} redirects to {other}, which is a different host.\n"
                                 f"      That is probably a vhost name. Point the name at this IP in /etc/hosts\n"
                                 f"      and run again with -t {other}"), ""
                cur = nxt
                hops += 1
                if hops >= 5:
                    return url, f"{url} keeps redirecting ({hops} hops, last to {cur})", ""
        except requests.RequestException as exc:
            problems.append(f"{cur}  ->  {_reason(exc)}")
            continue
        if _same_origin(url, cur):
            return url, "", ""
        p = urlparse(cur)
        landed = f"{p.scheme}://{p.netloc}/"
        return landed, "", f"{url} redirected to {landed}; crawling there"
    return urls[0], "\n".join(problems), ""


def _reason(exc: Exception) -> str:
    """The one phrase in a requests error that tells you what to do next."""
    text = str(exc)
    for needle, short in (
        ("Connection refused", "connection refused (port closed, or no web server there)"),
        ("timed out", "timed out (filtered, or the wrong port)"),
        ("Name or service not known", "hostname does not resolve (add it to /etc/hosts)"),
        ("No route to host", "no route to host (VPN up? right subnet?)"),
        ("Network is unreachable", "network unreachable (VPN up?)"),
        ("SSL", "TLS handshake failed"),
        ("MissingSchema", "no http:// or https:// on the target"),
    ):
        if needle in text:
            return short
    return f"{type(exc).__name__}: {text[:90]}"


def fetch_page(
    session: requests.Session,
    url: str,
    timeout: float,
    max_bytes: int,
) -> PageResult | None:
    try:
        resp = session.get(url, timeout=timeout, verify=False, allow_redirects=True, stream=True)
        raw = resp.content[:max_bytes]
        encoding = resp.encoding or resp.apparent_encoding or "utf-8"
        text = raw.decode(encoding, errors="replace")
        content_type = resp.headers.get("content-type", "")
        headers = {k.lower(): v for k, v in resp.headers.items()}
        params = _extract_params(resp.url)
        forms: list[dict] = []
        links: list[str] = []
        scripts: list[str] = []
        if _BS4 and "html" in content_type:
            soup = BeautifulSoup(text, "html.parser")
            forms = _extract_forms(soup)
            links, scripts = _extract_links(soup, resp.url)
        return PageResult(
            url=resp.url,
            status=resp.status_code,
            content_type=content_type,
            headers=headers,
            forms=forms,
            params=params,
            links=links,
            scripts=scripts,
        )
    except requests.RequestException:
        return None


def crawl(
    start_url: str,
    session: requests.Session,
    timeout: float,
    max_bytes: int,
    max_pages: int,
    delay: float,
    verbose: bool,
) -> list[PageResult]:
    visited: set[str] = set()
    queue: list[str] = [start_url] + _seed_urls(session, start_url, timeout)
    results: list[PageResult] = []

    while queue and len(results) < max_pages:
        url = queue.pop(0)
        norm = _normalise(url)
        if norm in visited:
            continue
        visited.add(norm)

        if verbose:
            print(f"  [crawl] {url}")

        page = fetch_page(session, url, timeout, max_bytes)
        if delay:
            time.sleep(delay)
        if not page:
            continue
        if not _same_origin(start_url, page.url):
            if verbose:
                print(f"  [crawl] {url} left the target for {page.url}; not following")
            continue

        results.append(page)

        for link in page.links:
            if _normalise(link) not in visited:
                queue.append(link)

    return results
