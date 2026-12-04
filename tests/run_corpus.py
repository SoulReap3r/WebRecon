#!/usr/bin/env python3
"""Run WebRecon against every fixture app in tests/fixtures and check expectations.

Each fixture is a tiny PHP app served on 127.0.0.1 by `php -S`. Nothing here
touches a real target. The fixtures model the ways real pages fool a scanner:
pages that contain "root" or "49" without being vulnerable, parameters that
reflect their input, a site that answers 200 to every path. expect.json in each
fixture says what WebRecon must and must not report.

    python3 tests/run_corpus.py            # all fixtures
    python3 tests/run_corpus.py forms      # one
    python3 tests/run_corpus.py -v forms   # and keep WebRecon's own output
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.path.join(ROOT, "tests", "fixtures")
BASE_PORT = 8101


def _wait(port: int, secs: float = 5.0) -> bool:
    # a TCP connect, not an HTTP GET: a fixture that redirects off-host would
    # make urllib chase the redirect and report the server as down
    end = time.time() + secs
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def _serve(fixture: str, port: int) -> subprocess.Popen:
    d = os.path.join(FIX, fixture)
    # sitemap needs the real port
    sm = os.path.join(d, "sitemap.xml")
    if os.path.exists(sm):
        txt = open(sm).read()
        if "__PORT__" in txt:
            open(sm + ".live", "w").write(txt.replace("__PORT__", str(port)))
            shutil.copy(sm + ".live", sm)
    cmd = ["php", "-S", f"127.0.0.1:{port}", "-t", d]
    router = os.path.join(d, "router.php")
    if os.path.exists(router):
        cmd.append(router)
    return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _restore_sitemap(fixture: str) -> None:
    d = os.path.join(FIX, fixture)
    sm = os.path.join(d, "sitemap.xml")
    if os.path.exists(sm + ".live"):
        txt = open(sm).read()
        import re
        open(sm, "w").write(re.sub(r"127\.0\.0\.1:\d+", "127.0.0.1:__PORT__", txt))
        os.remove(sm + ".live")


def _run(port: int, out: str, verbose: bool) -> int:
    env = dict(os.environ, PYTHONPATH=ROOT)
    cmd = [sys.executable, "-m", "WebRecon", "-t", f"http://127.0.0.1:{port}/", "--mode", "full",
           "--no-color", "--no-banner", "--json-output", out, "--md-output", out + ".md"]
    r = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
    if verbose:
        print(r.stdout)
        print(r.stderr, file=sys.stderr)
    return r.returncode, r.stdout


def _check(report: dict, exp: dict) -> list[tuple[bool, str]]:
    vec = {v["vector"]: v for v in report["vectors"]}
    sigs = [s for v in report["vectors"] for s in v["signals"]]
    probes = [s for s in sigs if s["source"] == "probe"]
    confirmed = {v["vector"] for v in report["vectors"]
                 if any(s["source"] == "probe" and s["weight"] >= 10 for s in v["signals"])}
    probed = {v["vector"] for v in report["vectors"] if any(s["source"] == "probe" for s in v["signals"])}
    high = {v["vector"] for v in report["vectors"] if v["confidence"] == "HIGH"}
    res = []
    for v in exp.get("confirmed", []):
        res.append((v in confirmed, f"{v} confirmed by a probe"))
    for v in exp.get("absent_confirmed", []):
        res.append((v not in confirmed, f"{v} not confirmed"))
    for v in exp.get("high", []):
        res.append((v in high, f"{v} is HIGH"))
    for v in exp.get("not_high", []):
        res.append((v not in high, f"{v} is not HIGH"))
    for v in exp.get("probe_present", []):
        res.append((v in probed, f"{v} has probe evidence"))
    for frag in exp.get("no_probe_url_contains", []):
        res.append((not any(frag in s["url"] for s in probes), f"no probe finding on *{frag}*"))
    for frag in exp.get("probe_detail_contains", []):
        res.append((any(frag in s["detail"] for s in probes), f"a probe finding says {frag!r}"))
    for frag, n in exp.get("probe_detail_count_at_most", {}).items():
        c = sum(1 for s in probes if frag in s["detail"])
        res.append((c <= n, f"{frag!r} reported at most {n} time(s) (got {c})"))
    for src in exp.get("signal_sources", []):
        res.append((any(s["source"] == src for s in sigs), f"a signal from source {src!r}"))
    if "max_pathscan" in exp:
        c = sum(1 for s in sigs if s["source"] == "pathscan")
        res.append((c <= exp["max_pathscan"], f"pathscan signals <= {exp['max_pathscan']} (got {c})"))
    for frag in exp.get("pathscan_detail_contains", []):
        res.append((any(s["source"] == "pathscan" and frag in s["detail"] for s in sigs), f"pathscan found {frag!r}"))
    for v, cap in exp.get("max_score", {}).items():
        got = vec.get(v, {}).get("score", 0)
        res.append((got <= cap, f"{v} score <= {cap} (got {got})"))
    if "pages_at_least" in exp:
        n = report.get("pages_crawled", 0)
        res.append((n >= exp["pages_at_least"], f"crawled at least {exp['pages_at_least']} pages (got {n})"))
    for frag in exp.get("crawled_contains", []):
        res.append((any(frag in u for u in report.get("pages", [])), f"crawled a page matching *{frag}*"))
    return res


def main(argv: list[str]) -> int:
    verbose = "-v" in argv
    names = [a for a in argv if not a.startswith("-")] or sorted(os.listdir(FIX))
    if not shutil.which("php"):
        print("php is not installed; the corpus needs `php -S`")
        return 2
    failures = 0
    for i, name in enumerate(names):
        port = BASE_PORT + i
        exp = json.load(open(os.path.join(FIX, name, "expect.json")))
        out = os.path.join(ROOT, "tests", f".{name}.json")
        srv = _serve(name, port)
        try:
            if not _wait(port):
                print(f"== {name}: php -S did not come up on {port}")
                failures += 1
                continue
            rc, stdout = _run(port, out, verbose)
            if exp.get("expect_no_report"):
                results = [(rc == 1, "exit code is 1"), (not os.path.exists(out), "no report written")]
                results += [(frag in stdout, f"output says {frag!r}") for frag in exp.get("stdout_contains", [])]
                bad = [r for r in results if not r[0]]
                failures += len(bad)
                print(f"== {name}: {len(results) - len(bad)}/{len(results)} checks")
                for ok, what in results:
                    print(f"   {'PASS' if ok else 'FAIL'}  {what}")
                continue
            if not os.path.exists(out):
                print(f"== {name}: WebRecon wrote no report (exit {rc})")
                failures += 1
                continue
            report = json.load(open(out))
            results = _check(report, exp)
            md = open(out + ".md").read() if os.path.exists(out + ".md") else ""
            for frag in exp.get("md_contains", []):
                results.append((frag in md, f"the markdown report contains {frag!r}"))
            bad = [r for r in results if not r[0]]
            failures += len(bad)
            print(f"== {name}: {len(results) - len(bad)}/{len(results)} checks")
            for ok, what in results:
                print(f"   {'PASS' if ok else 'FAIL'}  {what}")
        finally:
            srv.terminate()
            try:
                srv.wait(timeout=3)
            except subprocess.TimeoutExpired:
                srv.kill()
            _restore_sitemap(name)
            for f in (out, out + ".md"):
                if os.path.exists(f):
                    os.remove(f)
    print(f"\n{'ALL PASS' if not failures else f'{failures} FAILED'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
