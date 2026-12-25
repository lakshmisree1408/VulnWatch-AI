from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Vulnerability
from app.retrieval.documents import prepare_document
from app.retrieval.runtime import RetrievalRuntime
from app.retrieval.vector_store import metadata_filter
from app.schemas.semantic import SemanticHit, SemanticResponse


def semantic_search(
    session: Session,
    runtime: RetrievalRuntime,
    q: str,
    limit: int,
    severity: str | None = None,
    kev_only: bool | None = None,
) -> SemanticResponse:
    count = runtime.store.count()
    if count == 0:
        # No model initialization/network request is necessary for an empty collection.
        return SemanticResponse(
            query=q, items=[], indexed_count=0, candidates_examined=0
        )
    embedding = runtime.embedder.encode([q])[0]
    # Overfetch to exclude deleted or stale PostgreSQL records without returning invented/stale data.
    candidate_limit = min(count, max(limit * 5, 100))
    result = runtime.store.query(
        embedding, candidate_limit, metadata_filter(severity, kev_only)
    )
    ids = result["ids"][0]
    rows = {
        row.cve_id: row
        for row in session.scalars(
            select(Vulnerability).where(Vulnerability.cve_id.in_(ids))
        )
    }
    hits = []
    skipped = 0
    for cve_id, distance, metadata in zip(
        ids, result["distances"][0], result["metadatas"][0], strict=True
    ):
        row = rows.get(cve_id)
        if (
            row is None
            or prepare_document(row).content_hash != metadata.get("content_hash")
            or (severity and (row.severity or "UNKNOWN") != severity)
            or (kev_only is not None and row.is_kev != kev_only)
        ):
            skipped += 1
            continue
        if len(hits) < limit:
            hits.append(
                SemanticHit(
                    **{
                        key: getattr(row, key)
                        for key in (
                            "cve_id",
                            "description",
                            "published_at",
                            "last_modified_at",
                            "cvss_score",
                            "severity",
                            "is_kev",
                            "kev_date_added",
                        )
                    },
                    distance=float(distance),
                    cosine_similarity=1 - float(distance),
                    source_references=row.source_references,
                )
            )
    return SemanticResponse(
        query=q,
        items=hits,
        indexed_count=count,
        candidates_examined=len(ids),
        stale_candidates_skipped=skipped,
    )
