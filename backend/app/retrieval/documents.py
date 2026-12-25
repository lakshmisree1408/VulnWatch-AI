"""Deterministic, bounded projection of public PostgreSQL advisory fields."""

import hashlib
import json
from dataclasses import dataclass
from datetime import timezone

from app.db.models import Vulnerability

DOCUMENT_VERSION = "cve-v1"
MAX_DOCUMENT_CHARS = 6000


def compact(value, budget: int) -> str:
    text = " ".join(str(value).split())
    return text if len(text) <= budget else text[: budget - 14] + " [truncated]"


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


@dataclass(frozen=True)
class Document:
    id: str
    text: str
    content_hash: str
    metadata: dict[str, str | float | bool]


def prepare_document(row: Vulnerability) -> Document:
    published = row.published_at
    if published.tzinfo is None:
        published = published.replace(tzinfo=timezone.utc)
    published_text = published.astimezone(timezone.utc).isoformat()
    references = row.source_references or []
    affected = row.affected_software or []
    # Hash all relevant source fields, including sections omitted from the bounded text.
    projection = {
        "version": DOCUMENT_VERSION,
        "cve_id": row.cve_id,
        "description": row.description,
        "cvss": row.cvss_score,
        "severity": row.severity,
        "published_at": published_text,
        "affected": affected,
        "references": references,
        "kev": bool(row.is_kev),
        "kev_date_added": row.kev_date_added.isoformat()
        if row.kev_date_added
        else None,
    }
    content_hash = hashlib.sha256(canonical(projection).encode()).hexdigest()
    text = "\n".join(
        [
            f"CVE ID: {row.cve_id}",
            f"Description: {compact(row.description or 'Not supplied by source.', 3000)}",
            f"Severity: {row.severity or 'UNKNOWN (not supplied)'}; CVSS: {row.cvss_score if row.cvss_score is not None else 'not supplied'}",
            f"Published: {published_text}",
            f"CISA KEV: {'listed as known exploited' if row.is_kev else 'not listed in the cached catalog'}",
            f"KEV date added: {row.kev_date_added.isoformat() if row.kev_date_added else 'not supplied'}",
            f"Affected software (source configurations): {compact(canonical(affected), 1400) if affected else 'Not supplied.'}",
            f"Advisory references: {compact(canonical(references), 1000) if references else 'Not supplied.'}",
        ]
    )
    assert len(text) <= MAX_DOCUMENT_CHARS
    metadata: dict[str, str | float | bool] = {
        "cve_id": row.cve_id,
        "content_hash": content_hash,
        "document_version": DOCUMENT_VERSION,
        "severity": row.severity or "UNKNOWN",
        "is_kev": bool(row.is_kev),
        "published_at": published_text,
    }
    if row.cvss_score is not None:
        metadata["cvss_score"] = row.cvss_score
    return Document(row.cve_id, text, content_hash, metadata)
