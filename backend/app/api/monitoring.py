from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.service import administrator, current_user
from app.db.models import (
    Alert,
    MonitoringRun,
    Software,
    SoftwareMatch,
    SyncRun,
    SyncState,
    User,
)
from app.db.session import get_session
from app.monitoring.service import preferences, refresh_matches
from app.schemas.monitoring import (
    AlertUpdate,
    MonitoringPreferences,
    SoftwareInput,
    SoftwareOutput,
)

router = APIRouter(tags=["monitoring"])


def mutation(request: Request):
    origin = request.headers.get("origin")
    if origin and origin not in request.app.state.settings.cors_origins:
        raise HTTPException(403, "Origin is not allowed.")


def asset(session, key, owner_id):
    item = session.get(Software, str(key))
    if item is None or item.owner_id != owner_id:
        raise HTTPException(404, "Software record not found.")
    return item


@router.get("/software", response_model=list[SoftwareOutput])
def inventory(
    session: Session = Depends(get_session), user: User = Depends(current_user)
):
    return list(
        session.scalars(
            select(Software)
            .where(Software.owner_id == user.id)
            .order_by(Software.name)
            .limit(1000)
        )
    )


@router.post(
    "/software",
    response_model=SoftwareOutput,
    status_code=201,
    dependencies=[Depends(mutation)],
)
def create_software(
    body: SoftwareInput,
    session: Session = Depends(get_session),
    user: User = Depends(current_user),
):
    if (
        session.scalar(
            select(func.count())
            .select_from(Software)
            .where(Software.owner_id == user.id)
        )
        >= 1000
    ):
        raise HTTPException(409, "Local inventory limit reached (1000).")
    item = Software(id=str(uuid4()), owner_id=user.id, **body.model_dump())
    session.add(item)
    session.flush()
    refresh_matches(session, [item.id])
    session.commit()
    session.refresh(item)
    return item


@router.put(
    "/software/{software_id}",
    response_model=SoftwareOutput,
    dependencies=[Depends(mutation)],
)
def edit_software(
    software_id: UUID,
    body: SoftwareInput,
    session: Session = Depends(get_session),
    user: User = Depends(current_user),
):
    item = asset(session, software_id, user.id)
    for key, value in body.model_dump().items():
        setattr(item, key, value)
    session.flush()
    refresh_matches(session, [item.id])
    session.commit()
    session.refresh(item)
    return item


@router.delete(
    "/software/{software_id}", status_code=204, dependencies=[Depends(mutation)]
)
def delete_software(
    software_id: UUID,
    session: Session = Depends(get_session),
    user: User = Depends(current_user),
):
    session.delete(asset(session, software_id, user.id))
    session.commit()
    return Response(status_code=204)


@router.get("/software/{software_id}/matches")
def matches(
    software_id: UUID,
    session: Session = Depends(get_session),
    user: User = Depends(current_user),
):
    asset(session, software_id, user.id)
    return {
        "items": list(
            session.scalars(
                select(SoftwareMatch)
                .where(SoftwareMatch.software_id == str(software_id))
                .order_by(SoftwareMatch.cve_id)
                .limit(1000)
            )
        ),
        "limitation": "No matches does not establish that installed software is unaffected. Exposure is unknown.",
    }


@router.get("/alerts")
def alerts(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    unread_only: bool = False,
    session: Session = Depends(get_session),
    user: User = Depends(current_user),
):
    query = select(Alert).where(Alert.owner_id == user.id)
    if unread_only:
        query = query.where(Alert.is_read.is_(False))
    total = session.scalar(select(func.count()).select_from(query.subquery()))
    return {
        "items": list(
            session.scalars(
                query.order_by(Alert.created_at.desc(), Alert.id)
                .offset((page - 1) * page_size)
                .limit(page_size)
            )
        ),
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.patch("/alerts/{alert_id}", dependencies=[Depends(mutation)])
def read_alert(
    alert_id: UUID,
    body: AlertUpdate,
    session: Session = Depends(get_session),
    user: User = Depends(current_user),
):
    item = session.get(Alert, str(alert_id))
    if item is None or item.owner_id != user.id:
        raise HTTPException(404, "Alert not found.")
    item.is_read = body.is_read
    session.commit()
    return {"id": item.id, "is_read": item.is_read}


@router.get("/monitoring/status")
def status(session: Session = Depends(get_session), user: User = Depends(current_user)):
    config = preferences(session)
    session.commit()
    return {
        "can_edit": user.is_admin,
        "preferences": MonitoringPreferences.model_validate(
            config, from_attributes=True
        ),
        "heartbeat_at": config.heartbeat_at,
        "next_run_at": config.next_run_at,
        "last_success_at": config.last_success_at,
        "scheduler": "Separate opt-in process; enabled configuration alone does not prove a worker is running.",
    }


@router.patch("/monitoring/preferences", dependencies=[Depends(mutation)])
def configure(
    body: MonitoringPreferences,
    session: Session = Depends(get_session),
    user: User = Depends(administrator),
):
    config = preferences(session)
    for key, value in body.model_dump().items():
        setattr(config, key, value)
    session.commit()
    return body


@router.post("/monitoring/refresh", dependencies=[Depends(mutation)])
def refresh(
    session: Session = Depends(get_session), user: User = Depends(current_user)
):
    result = refresh_matches(session, owner_id=user.id)
    session.commit()
    return result


@router.get("/monitoring/history")
def history(
    session: Session = Depends(get_session), user: User = Depends(current_user)
):
    return {
        "monitoring": [
            {"id": run.id, "status": run.status, "started_at": run.started_at,
             "finished_at": run.finished_at, "error": run.error,
             "details": run.details if user.is_admin else {}}
            for run in session.scalars(select(MonitoringRun).order_by(MonitoringRun.started_at.desc()).limit(50))
        ],
        "sources": list(
            session.scalars(
                select(SyncRun).order_by(SyncRun.started_at.desc()).limit(50)
            )
        ),
        "checkpoints": list(session.scalars(select(SyncState))),
    }
