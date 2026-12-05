"""Academic venue catalog with independent CCF & CORE rankings (never conflated with preprints)."""
from __future__ import annotations

VENUE_CATALOG: dict[str, dict] = {
    "IEEE Symposium on Security and Privacy": {"short": "IEEE S&P", "type": "conference", "ccf": "A", "core": "A*", "area": "security"},
    "USENIX Security Symposium": {"short": "USENIX Security", "type": "conference", "ccf": "A", "core": "A*", "area": "security"},
    "ACM CCS": {"short": "ACM CCS", "type": "conference", "ccf": "A", "core": "A*", "area": "security"},
    "NDSS": {"short": "NDSS", "type": "conference", "ccf": "B", "core": "A*", "area": "security"},
    "RAID": {"short": "RAID", "type": "conference", "ccf": "B", "core": "A", "area": "security"},
    "ACSAC": {"short": "ACSAC", "type": "conference", "ccf": "B", "core": "A", "area": "security"},
    "ICSE": {"short": "ICSE", "type": "conference", "ccf": "A", "core": "A*", "area": "se"},
    "FSE": {"short": "FSE", "type": "conference", "ccf": "A", "core": "A*", "area": "se"},
    "ASE": {"short": "ASE", "type": "conference", "ccf": "A", "core": "A*", "area": "se"},
    "ISSTA": {"short": "ISSTA", "type": "conference", "ccf": "A", "core": "A", "area": "se"},
    "The Web Conference": {"short": "WWW", "type": "conference", "ccf": "A", "core": "A*", "area": "web"},
    "IMC": {"short": "IMC", "type": "conference", "ccf": "B", "core": "A", "area": "network"},
    "IEEE TDSC": {"short": "IEEE TDSC", "type": "journal", "ccf": "A", "core": "A*", "area": "security"},
    "IEEE TIFS": {"short": "IEEE TIFS", "type": "journal", "ccf": "A", "core": "A*", "area": "security"},
    "ACM TOPS": {"short": "ACM TOPS", "type": "journal", "ccf": "B", "core": "A", "area": "security"},
    "ACM TOSEM": {"short": "ACM TOSEM", "type": "journal", "ccf": "A", "core": "A*", "area": "se"},
    "IEEE TSE": {"short": "IEEE TSE", "type": "journal", "ccf": "A", "core": "A*", "area": "se"},
    "ACM Computing Surveys": {"short": "CSUR", "type": "journal", "ccf": "A", "core": "A*", "area": "survey"},
    "Computers & Security": {"short": "COSE", "type": "journal", "ccf": "B", "core": "B", "area": "security"},
}

ARXIV_CATEGORIES = ("cs.CR", "cs.SE", "cs.PL", "cs.NI", "cs.AI", "cs.DC")

HIGH_VALUE_KEYWORDS = (
    "vulnerability", "authorization", "authentication", "oauth", "oidc", "bola", "idor",
    "smuggling", "cache poisoning", "parser differential", "microservice", "kubernetes",
    "patch", "fuzzing", "differential testing", "invariant", "supply chain", "llm",
    "agent", "mcp", "prompt injection", "business logic", "race condition", "state machine",
    "static analysis", "program analysis", "graphql", "api security", "multi-tenant",
)


def classify_venue(venue_name: str) -> dict:
    v = (venue_name or "").strip()
    vl = v.lower()
    for canonical, meta in VENUE_CATALOG.items():
        if canonical.lower() in vl or meta["short"].lower() == vl:
            return {
                "venue": canonical,
                "venue_type": meta["type"],
                "ccf_rank": meta["ccf"],
                "core_rank": meta["core"],
                "quality_tier": "Peer-reviewed",
            }
    if "arxiv" in vl or not v:
        return {
            "venue": "arXiv",
            "venue_type": "preprint",
            "ccf_rank": "N/A",
            "core_rank": "N/A",
            "quality_tier": "Unverified",
        }
    return {
        "venue": v,
        "venue_type": "report",
        "ccf_rank": "N/A",
        "core_rank": "N/A",
        "quality_tier": "Community-reported",
    }


def score_paper_relevance(title: str, abstract: str, venue_meta: dict, has_code: bool = False) -> float:
    """Internal research priority score (0-100). Never replaces peer review."""
    text = f"{title} {abstract}".lower()
    kw_hits = sum(1 for kw in HIGH_VALUE_KEYWORDS if kw in text)
    score = min(45.0, kw_hits * 7.5)
    if venue_meta.get("ccf_rank") == "A":
        score += 25.0
    elif venue_meta.get("ccf_rank") == "B":
        score += 18.0
    elif venue_meta.get("venue_type") == "preprint":
        score += 8.0
    if has_code:
        score += 15.0
    if any(k in text for k in ("cve-", "zero-day", "real-world", "bug bounty", "patch")):
        score += 15.0
    return round(min(100.0, score), 2)
