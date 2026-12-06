"""Academic venue catalog with independent CCF & CORE rankings (never conflated with preprints)."""
from __future__ import annotations

import re

VENUE_CATALOG: dict[str, dict] = {
    "IEEE Symposium on Security and Privacy": {
        "short": "IEEE S&P", "type": "conference", "ccf": "A", "core": "A*", "area": "security",
        "aliases": ("symposium on security and privacy", "ieee s&p", "ieee sp"),
    },
    "USENIX Security Symposium": {
        "short": "USENIX Security", "type": "conference", "ccf": "A", "core": "A*", "area": "security",
        "aliases": ("usenix security",),
    },
    "ACM CCS": {
        "short": "ACM CCS", "type": "conference", "ccf": "A", "core": "A*", "area": "security",
        "aliases": ("computer and communications security", "acm sigsac conference on computer and communications security", "acm ccs"),
    },
    "NDSS": {
        "short": "NDSS", "type": "conference", "ccf": "B", "core": "A*", "area": "security",
        "aliases": ("network and distributed system security", "ndss symposium"),
    },
    "RAID": {
        "short": "RAID", "type": "conference", "ccf": "B", "core": "A*", "area": "security",
        "aliases": ("research in attacks, intrusions and defenses",),
    },
    "ACSAC": {
        "short": "ACSAC", "type": "conference", "ccf": "B", "core": "A*", "area": "security",
        "aliases": ("annual computer security applications conference",),
    },
    "ICSE": {
        "short": "ICSE", "type": "conference", "ccf": "A", "core": "A*", "area": "se",
        "aliases": ("international conference on software engineering",),
    },
    "FSE": {
        "short": "FSE", "type": "conference", "ccf": "A", "core": "A*", "area": "se",
        "aliases": ("foundations of software engineering", "esec/fse"),
    },
    "ASE": {
        "short": "ASE", "type": "conference", "ccf": "A", "core": "A*", "area": "se",
        "aliases": ("automated software engineering",),
    },
    "ISSTA": {
        "short": "ISSTA", "type": "conference", "ccf": "A", "core": "A*", "area": "se",
        "aliases": ("international symposium on software testing and analysis",),
    },
    "The Web Conference": {
        "short": "WWW", "type": "conference", "ccf": "A", "core": "A*", "area": "web",
        "aliases": ("acm web conference", "the web conference", "world wide web"),
    },
    "IMC": {
        "short": "IMC", "type": "conference", "ccf": "B", "core": "A", "area": "network",
        "aliases": ("internet measurement conference",),
    },
    "IEEE TDSC": {
        "short": "IEEE TDSC", "type": "journal", "ccf": "A", "core": "A*", "area": "security",
        "aliases": ("transactions on dependable and secure computing",),
    },
    "IEEE TIFS": {
        "short": "IEEE TIFS", "type": "journal", "ccf": "A", "core": "A*", "area": "security",
        "aliases": ("transactions on information forensics and security",),
    },
    "ACM TOPS": {
        "short": "ACM TOPS", "type": "journal", "ccf": "B", "core": "A", "area": "security",
        "aliases": ("transactions on privacy and security",),
    },
    "ACM TOSEM": {
        "short": "ACM TOSEM", "type": "journal", "ccf": "A", "core": "A*", "area": "se",
        "aliases": ("transactions on software engineering and methodology",),
    },
    "IEEE TSE": {
        "short": "IEEE TSE", "type": "journal", "ccf": "A", "core": "A*", "area": "se",
        "aliases": ("transactions on software engineering",),
    },
    "ACM Computing Surveys": {
        "short": "CSUR", "type": "journal", "ccf": "A", "core": "A*", "area": "survey",
        "aliases": ("acm computing surveys",),
    },
    "Computers & Security": {
        "short": "COSE", "type": "journal", "ccf": "B", "core": "B", "area": "security",
        "aliases": ("computers & security",),
    },
}

ARXIV_CATEGORIES = ("cs.CR", "cs.SE", "cs.PL", "cs.NI", "cs.AI", "cs.DC")

HIGH_VALUE_KEYWORDS = (
    "vulnerability", "authorization", "authentication", "oauth", "oidc", "bola", "idor",
    "smuggling", "cache poisoning", "parser differential", "microservice", "kubernetes",
    "patch", "fuzzing", "differential testing", "invariant", "supply chain", "prompt injection",
    "jailbreak", "mcp", "business logic", "race condition", "state machine",
    "static analysis", "program analysis", "graphql", "api security", "multi-tenant",
    "exploit", "sandbox", "privilege escalation", "ssrf", "xss", "xxe", "deserialization",
)

STRICT_SECURITY_RE = re.compile(
    r"\b(vulnerabilit\w*|exploit\w*|authoriz\w*|authenticat\w*|access control|fuzz\w*|"
    r"cve-\d{4}-\d+|zero[- ]day|ssrf|xss|xxe|sqli|sql injection|csrf|rce|smuggl\w*|"
    r"cache poison\w*|prompt injection|jailbreak\w*|supply[- ]chain|malware|ransomware|"
    r"backdoor|privilege escalation|sandbox escape|oauth|oidc|jwt|security patch|"
    r"side[- ]channel|memory safety|buffer overflow|use[- ]after[- ]free|deserializ\w*|"
    r"api security|cloud security|web security|llm security|agent security|cybersecurity|"
    r"intrusion|adversarial attack|red[- ]team\w*|bypass\w*|idor|bola|toctou|"
    r"information disclosure|data leak\w*|remote code execution|command injection|"
    r"path traversal|arbitrary file|crypto\w*|tls|ssl|dnssec|bgp hijack|ddos|botnet|"
    r"phishing|smart contract security|reentrancy|audit\w*)\b",
    re.I,
)


def classify_venue(venue_name: str) -> dict:
    v = (venue_name or "").strip()
    vl = v.lower()
    for canonical, meta in VENUE_CATALOG.items():
        aliases = meta.get("aliases", ())
        if canonical.lower() in vl or meta["short"].lower() == vl or any(a in vl for a in aliases):
            return {
                "venue": canonical,
                "venue_type": meta["type"],
                "ccf_rank": meta["ccf"],
                "core_rank": meta["core"],
                "quality_tier": "Peer-reviewed",
                "area": meta["area"],
            }
    if "arxiv" in vl or not v:
        return {
            "venue": "arXiv",
            "venue_type": "preprint",
            "ccf_rank": "N/A",
            "core_rank": "N/A",
            "quality_tier": "Unverified",
            "area": "preprint",
        }
    return {
        "venue": v,
        "venue_type": "report",
        "ccf_rank": "N/A",
        "core_rank": "N/A",
        "quality_tier": "Community-reported",
        "area": "other",
    }


def is_security_relevant_paper(title: str, abstract: str, venue_meta: dict, area: str = "") -> bool:
    """Strictly filter out non-security noise (e.g., generic LLM/CAD/traffic/economics papers)."""
    if venue_meta.get("area") == "security" and venue_meta.get("ccf_rank") in ("A", "B"):
        return True
    text = f"{title} {abstract}"
    if area == "cs.CR":
        return bool(STRICT_SECURITY_RE.search(text)) or "security" in title.lower() or "privacy" in title.lower()
    # Non-cs.CR or non-pure-security venues must strongly match security semantics in title or abstract
    return bool(STRICT_SECURITY_RE.search(text))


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
    if any(k in text for k in ("cve-", "zero-day", "real-world", "bug bounty", "patch", "exploit")):
        score += 15.0
    return round(min(100.0, score), 2)
