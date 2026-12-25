from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.db.models import KevEntry, SyncRun, SyncState, Vulnerability
from app.db.session import get_session
from app.schemas.vulnerability import (
    SourceStatus,
    VulnerabilityDetail,
    VulnerabilityPage,
    VulnerabilityStats,
    VulnerabilitySummary,
)

router = APIRouter(tags=["vulnerabilities"])
DB = Annotated[Session, Depends(get_session)]
Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"]
Sort = Literal["published_desc", "published_asc"]


def query_page(
    session: Session,
    page: int,
    page_size: int,
    search: str | None,
    severity: str | None,
    kev: bool | None,
    sort: Sort,
) -> VulnerabilityPage:
    filters = []
    if search and search.strip():
        # Escape LIKE metacharacters so user input is a literal substring.
        term = (
            search.strip().replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_")
        )
        filters.append(
            or_(
                Vulnerability.cve_id.ilike(f"%{term}%", escape="\\"),
                Vulnerability.description.ilike(f"%{term}%", escape="\\"),
            )
        )
    if severity:
        filters.append(
            Vulnerability.severity.is_(None)
            if severity == "UNKNOWN"
            else Vulnerability.severity == severity
        )
    if kev is not None:
        filters.append(Vulnerability.is_kev == kev)
    total = (
        session.scalar(select(func.count()).select_from(Vulnerability).where(*filters))
        or 0
    )
    date_order = (
        Vulnerability.published_at.asc()
        if sort == "published_asc"
        else Vulnerability.published_at.desc()
    )
    rows = session.scalars(
        select(Vulnerability)
        .where(*filters)
        .order_by(date_order, Vulnerability.cve_id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    return VulnerabilityPage(
        items=[VulnerabilitySummary.model_validate(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=(total + page_size - 1) // page_size,
    )


@router.get("", response_model=VulnerabilityPage)
def list_vulnerabilities(
    session: DB,
    page: int = Query(1, ge=1, le=100000),
    page_size: int = Query(20, ge=1, le=100),
    search: str | None = Query(None, max_length=200),
    severity: Severity | None = None,
    kev: bool | None = None,
    sort: Sort = "published_desc",
):
    return query_page(session, page, page_size, search, severity, kev, sort)


# Static paths must be registered before the CVE parameter route.
@router.get("/stats", response_model=VulnerabilityStats)
def stats(session: DB):
    distribution = {
        key: 0 for key in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN")
    }
    for severity, count in session.execute(
        select(Vulnerability.severity, func.count()).group_by(Vulnerability.severity)
    ):
        distribution[severity or "UNKNOWN"] = count
    sources = {}
    for name in ("nvd", "cisa"):
        state = session.get(SyncState, name)
        run = session.scalar(
            select(SyncRun)
            .where(SyncRun.source == name)
            .order_by(SyncRun.id.desc())
            .limit(1)
        )
        sources[name] = SourceStatus(
            last_success_at=state.last_success_at if state else None,
            watermark=state.watermark if state else None,
            latest_status=run.status if run else None,
            latest_error=run.error if run else None,
        )
    return VulnerabilityStats(
        total=sum(distribution.values()),
        kev_catalog_count=session.scalar(select(func.count()).select_from(KevEntry)) or 0,
        kev_count=session.scalar(
            select(func.count())
            .select_from(Vulnerability)
            .where(Vulnerability.is_kev.is_(True))
        )
        or 0,
        severity_distribution=distribution,
        recent=query_page(session, 1, 5, None, None, None, "published_desc").items,
        sources=sources,
    )


@router.get("/kev", response_model=VulnerabilityPage)
def kev_vulnerabilities(
    session: DB,
    page: int = Query(1, ge=1, le=100000),
    page_size: int = Query(20, ge=1, le=100),
    search: str | None = Query(None, max_length=200),
    severity: Severity | None = None,
    sort: Sort = "published_desc",
):
    return query_page(session, page, page_size, search, severity, True, sort)


@router.get("/{cve_id}", response_model=VulnerabilityDetail)
def vulnerability(
    session: DB, cve_id: Annotated[str, Path(pattern=r"^CVE-\d{4}-\d{4,19}$")]
):
    row = session.get(Vulnerability, cve_id)
    if row is None:
        raise HTTPException(404, "Vulnerability not found.")
    return row
