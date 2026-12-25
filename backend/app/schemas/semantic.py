from typing import Any

from pydantic import BaseModel

from app.schemas.vulnerability import VulnerabilitySummary


class SemanticHit(VulnerabilitySummary):
    distance: float
    cosine_similarity: float
    source_references: list[Any]


class SemanticResponse(BaseModel):
    query: str
    items: list[SemanticHit]
    indexed_count: int
    candidates_examined: int
    stale_candidates_skipped: int = 0
    distance_metric: str = "cosine_distance"
    distance_semantics: str = "1 - cosine_similarity; lower distance is closer. Similarity is not a calibrated relevance probability."
    index_note: str = "Only indexed, unchanged PostgreSQL records are returned. Run manual indexing after data synchronization."
