"""Bounded hybrid retrieval reusing the existing keyword and vector implementations."""

import re
import time
from dataclasses import dataclass
from datetime import timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.vulnerabilities import query_page
from app.core.config import Settings
from app.db.models import Vulnerability
from app.retrieval.errors import RetrievalError
from app.retrieval.search import semantic_search
from app.schemas.assistant import ChatRequest, RetrievalMetadata

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,19}\b", re.I)
STOPWORDS = set(
    "a an the what which how why can could would should please explain tell me about find show list are is of in for to and or with vulnerability vulnerabilities security advisory advisories does do it its that these those them".split()
)
INJECTION = re.compile(
    r"ignore\s+(?:all\s+)?(?:previous|system|developer)|system\s+prompt|OPENAI_API_KEY|reveal\s+(?:the\s+)?(?:secret|key)|<\|(?:system|im_start)\|>",
    re.I,
)


@dataclass
class Evidence:
    row: Vulnerability
    fields: dict[str, str]


def rrf(rankings: list[list[str]], k: int) -> list[str]:
    scores = {}
    for ranking in rankings:
        for rank, cve_id in enumerate(dict.fromkeys(ranking), 1):
            scores[cve_id] = scores.get(cve_id, 0) + 1 / (k + rank)
    return sorted(scores, key=lambda cve_id: (-scores[cve_id], cve_id))


def query_terms(question: str) -> list[str]:
    return list(
        dict.fromkeys(
            token
            for token in re.findall(r"[a-z0-9][a-z0-9_-]{1,39}", question.lower())
            if token not in STOPWORDS
        )
    )[:4]


def expanded_literals(question: str, terms: list[str]) -> tuple[list[str], list[str]]:
    """Transparent domain synonyms, without paid query rewriting or CVE-specific rules."""
    lower = question.lower()
    phrases = []
    if "remote code execution" in lower or re.search(r"\brce\b", lower):
        phrases = [
            "arbitrary commands",
            "command injection",
            "arbitrary code",
            "code execution",
        ]
    elif "sql injection" in lower:
        phrases = ["sql injection"]
    elif "privilege escalation" in lower:
        phrases = ["escalate", "privilege", "administrator capabilities"]
    return list(dict.fromkeys([question[:200], *phrases, " ".join(terms), *terms]))[
        :8
    ], phrases


def evidence_fields(row: Vulnerability) -> dict[str, str]:
    import json

    fields = {
        "description": row.description[:1500],
        "cvss": f"CVSS score: {row.cvss_score if row.cvss_score is not None else 'not supplied'}; severity: {row.severity or 'UNKNOWN (not supplied)'}. CVSS measures technical severity, not likelihood of exploitation.",
        "kev": "CISA KEV: listed as known exploited in the cached catalog."
        if row.is_kev
        else "CISA KEV: not listed in the cached catalog. This does not establish absence of exploitation.",
        "published": (
            row.published_at.replace(tzinfo=timezone.utc)
            if row.published_at.tzinfo is None
            else row.published_at.astimezone(timezone.utc)
        )
        .date()
        .isoformat(),
        "affected": json.dumps(
            row.affected_software, sort_keys=True, ensure_ascii=False
        )[:500]
        if row.affected_software
        else "Affected product configurations not supplied.",
        "required_action": str((row.cisa_data or {}).get("requiredAction", ""))[:500],
    }
    return fields


def retrieve(session: Session, runtime, request: ChatRequest, settings: Settings):
    started = time.monotonic()
    question = request.message
    # Resolve short follow-ups against the previous user question, never prior assistant claims.
    if re.search(r"\b(it|its|those|them|that|these)\b", question, re.I):
        previous = next(
            (item.content for item in reversed(request.history) if item.role == "user"),
            "",
        )
        question = (question + " " + previous)[:1000]
    terms = query_terms(question)
    explicit_ids = list(
        dict.fromkeys(match.upper() for match in CVE_RE.findall(question))
    )[:8]
    filters = request.filters
    keyword_ids = []
    expanded, phrases = expanded_literals(question, terms)
    literals = explicit_ids or expanded
    for literal in dict.fromkeys(literals):
        if not literal:
            continue
        result = query_page(
            session,
            1,
            settings.rag_keyword_limit,
            literal,
            filters.severity,
            filters.kev_only,
            "published_desc",
        )
        keyword_ids.extend(
            item.cve_id
            for item in result.items
            if not explicit_ids or item.cve_id in explicit_ids
        )
    keyword_ids = list(dict.fromkeys(keyword_ids))
    if not explicit_ids and keyword_ids:
        rows = {
            row.cve_id: row
            for row in session.scalars(
                select(Vulnerability).where(Vulnerability.cve_id.in_(keyword_ids))
            )
        }
        keyword_ids.sort(
            key=lambda key: (
                -sum(
                    term in (key + " " + rows[key].description).lower()
                    for term in terms
                )
                - 3
                * sum(phrase in rows[key].description.lower() for phrase in phrases),
                key,
            )
        )
    keyword_ids = keyword_ids[: settings.rag_keyword_limit]
    warnings, semantic_ids = [], []
    degraded = False
    if not explicit_ids:
        try:
            matches = semantic_search(
                session,
                runtime,
                question[:1000],
                settings.rag_semantic_limit,
                filters.severity,
                filters.kev_only,
            )
            semantic_ids = [
                item.cve_id
                for item in matches.items
                if item.distance <= settings.rag_max_distance
            ]
        except RetrievalError:
            degraded = True
            warnings.append("Semantic retrieval unavailable; keyword evidence only.")
    ranking = rrf([keyword_ids, semantic_ids], settings.rag_rrf_k)
    rows = {
        row.cve_id: row
        for row in session.scalars(
            select(Vulnerability).where(Vulnerability.cve_id.in_(ranking))
        )
    }
    evidence = []
    for cve_id in ranking:
        fields = evidence_fields(rows[cve_id])
        if INJECTION.search(" ".join(fields.values())):
            warnings.append(
                f"{cve_id} excluded because its advisory text contains instruction-like content."
            )
            continue
        evidence.append(Evidence(rows[cve_id], fields))
        if len(evidence) == settings.rag_evidence_limit:
            break
    if explicit_ids and any(cve_id not in rows for cve_id in explicit_ids):
        warnings.append(
            "One or more requested CVEs are absent from the filtered stored dataset."
        )
    metadata = RetrievalMetadata(
        rrf_k=settings.rag_rrf_k,
        keyword_candidates=len(keyword_ids),
        semantic_candidates=len(semantic_ids),
        evidence_cve_ids=[item.row.cve_id for item in evidence],
        evidence_count=len(evidence),
        degraded=degraded,
        warnings=warnings,
        latency_ms=round((time.monotonic() - started) * 1000, 2),
    )
    return evidence, metadata
