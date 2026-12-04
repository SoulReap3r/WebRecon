from __future__ import annotations

from .models import PageResult, VectorScore, EndpointSignal


def score_vectors(pages: list[PageResult]) -> list[VectorScore]:
    """Sum the evidence per vector, counting each observation once.

    A plain sum rewarded site size, not likelihood: twelve pages with a "?id="
    parameter gave IDOR a score of 24 from one weak idea repeated, and a
    "x-powered-by: PHP" header counted again on every page. The same
    (vector, source, detail) now scores once; the signal keeps the first URL it
    was seen on and notes how many pages repeated it.
    """
    totals: dict[str, int] = {}
    kept: dict[str, dict[tuple, EndpointSignal]] = {}
    repeats: dict[tuple, int] = {}

    for page in pages:
        for sig in page.signals:
            key = (sig.vector, sig.source, sig.detail)
            bucket = kept.setdefault(sig.vector, {})
            if key in bucket:
                repeats[key] = repeats.get(key, 1) + 1
                continue
            bucket[key] = sig
            totals[sig.vector] = totals.get(sig.vector, 0) + sig.weight

    scores = []
    for vector, bucket in kept.items():
        signals = []
        for key, sig in bucket.items():
            n = repeats.get(key, 1)
            if n > 1:
                sig = EndpointSignal(url=sig.url, method=sig.method, source=sig.source,
                                     vector=sig.vector, weight=sig.weight,
                                     detail=f"{sig.detail}  (on {n} pages)")
            signals.append(sig)
        scores.append(VectorScore(vector=vector, score=totals[vector], signals=signals))
    return sorted(scores, key=lambda x: x.score, reverse=True)
