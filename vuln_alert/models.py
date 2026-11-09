from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)

SEVERITY_ORDER = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def severity_from_score(score: Optional[float]) -> Optional[str]:
    if score is None:
        return None
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


def extract_cves(*texts: str) -> list[str]:
    seen: dict[str, None] = {}
    for t in texts:
        for m in CVE_RE.findall(t or ""):
            seen[m.upper()] = None
    return list(seen)


@dataclass
class Alert:
    uid: str                      # globally unique, e.g. "nvd:CVE-2026-1234"
    source: str                   # source name shown to the user
    kind: str                     # "cve" | "advisory" | "kev" | "news"
    title: str
    url: str
    summary: str = ""
    published: Optional[datetime] = None
    score: Optional[float] = None
    severity: Optional[str] = None
    cves: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    products: list[str] = field(default_factory=list)
    matched_keywords: list[str] = field(default_factory=list)

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get((self.severity or "").upper(), -1)

    def text_blob(self) -> str:
        return " ".join([self.title, self.summary, " ".join(self.products), " ".join(self.cves)]).lower()
