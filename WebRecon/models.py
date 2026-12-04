from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class EndpointSignal:
    url: str
    method: str
    source: str          # "param", "path", "header", "form", "content-type"
    vector: str
    weight: int
    detail: str          # human-readable reason


@dataclass
class PageResult:
    url: str
    status: int
    content_type: str
    headers: dict[str, str]
    forms: list[dict]    # each: {action, method, fields: [{name, type}]}
    params: list[str]
    links: list[str]
    signals: list[EndpointSignal] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)   # <script src>, for jsextract; not crawled as pages


@dataclass
class VectorScore:
    vector: str
    score: int
    signals: list[EndpointSignal] = field(default_factory=list)

    @property
    def confidence(self) -> str:
        # HIGH needs a probe that actually confirmed something: weight 10, which
        # only the CONFIRMED branches award. A reflection or a 500-on-a-quote is
        # a lead, not a confirmation, and must not read the same. Score alone comes
        # from parameter names, paths and headers, so a stack of guesses used to
        # read HIGH with no evidence behind it: PHP plus a parameter called "q"
        # was enough to rank SQL injection next to a confirmed file read.
        probed = any(s.source == "probe" and s.weight >= 10 for s in self.signals)
        if self.score >= 6 and probed:
            return "HIGH"
        if self.score >= 3:
            return "MEDIUM"
        return "LOW"
