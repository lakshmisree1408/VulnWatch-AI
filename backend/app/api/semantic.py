from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app.api.vulnerabilities import Severity
from app.db.session import get_session
from app.retrieval.errors import RetrievalError
from app.retrieval.search import semantic_search
from app.schemas.semantic import SemanticResponse

router = APIRouter(tags=["semantic search"])


@router.get("/semantic", response_model=SemanticResponse)
def search(
    request: Request,
    session: Annotated[Session, Depends(get_session)],
    q: str = Query(min_length=1, max_length=1000),
    limit: int = Query(default=10, ge=1, le=50),
    severity: Severity | None = None,
    kev_only: bool | None = None,
):
    q = q.strip()
    if not q:
        raise HTTPException(422, "Search query must contain non-whitespace characters.")
    try:
        return semantic_search(
            session, request.app.state.retrieval, q, limit, severity, kev_only
        )
    except RetrievalError as exc:
        raise HTTPException(503, str(exc)) from None
