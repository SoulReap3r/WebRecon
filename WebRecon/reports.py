from __future__ import annotations

import json
from datetime import datetime, timezone

from .models import VectorScore, PageResult
from .constants import VECTORS


def build_report(
    target: str,
    pages: list[PageResult],
    scores: list[VectorScore],
    stack: dict[str, str],
) -> dict:
    return {
        "tool": "WebRecon",
        "target": target,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "stack": stack,
        "pages_crawled": len(pages),
        "pages": [p.url for p in pages if p.status],
        "vectors": [
            {
                "vector": vs.vector,
                "name": VECTORS.get(vs.vector, {}).get("name", vs.vector),
                "confidence": vs.confidence,
                "score": vs.score,
                "note": VECTORS.get(vs.vector, {}).get("note", ""),
                "signals": [
                    {"url": s.url, "source": s.source, "detail": s.detail, "weight": s.weight}
                    for s in vs.signals
                ],
            }
            for vs in scores
        ],
    }


def save_json(report: dict, path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)


def write_markdown(report: dict, path: str) -> None:
    """The same report as notes you can paste: ranked vectors, then the evidence."""
    lines = [f"# WebRecon: {report['target']}", "",
             f"- scanned: {report['timestamp']}",
             f"- pages crawled: {report['pages_crawled']}"]
    if report.get("stack"):
        lines.append("- stack: " + ", ".join(f"{k} {v}" for k, v in report["stack"].items()))
    lines += ["", "## Vectors", "", "| # | confidence | vector | score |", "|---|---|---|---|"]
    for i, v in enumerate(report["vectors"], 1):
        lines.append(f"| {i} | {v['confidence']} | {v['name']} | {v['score']} |")
    for v in report["vectors"]:
        lines += ["", f"## {v['name']}  ({v['confidence']}, score {v['score']})", ""]
        if v.get("note"):
            lines += [f"_{v['note']}_", ""]
        for s in v["signals"]:
            lines.append(f"- [{s['source']}] {s['detail']}  ")
            lines.append(f"  `{s['url']}`")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
