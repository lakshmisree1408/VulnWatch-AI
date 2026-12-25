"""Reports and sanitized read-only service configuration."""

import json

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.auth.service import current_user
from app.db.models import User
from app.db.session import get_session
from app.monitoring.reports import csv_report, pdf_report, report_data

router = APIRouter(tags=["reports and configuration"])


@router.get("/reports/summary")
def summary(
    session: Session = Depends(get_session), user: User = Depends(current_user)
):
    return report_data(session, user.id)


@router.get("/reports/export.csv")
def export_csv(
    session: Session = Depends(get_session), user: User = Depends(current_user)
):
    return Response(
        csv_report(report_data(session, user.id)),
        media_type="text/csv",
        headers={
            "Content-Disposition": 'attachment; filename="vulnwatch-report.csv"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/reports/export.pdf")
def export_pdf(
    session: Session = Depends(get_session), user: User = Depends(current_user)
):
    return Response(
        pdf_report(report_data(session, user.id)),
        media_type="application/pdf",
        headers={
            "Content-Disposition": 'attachment; filename="vulnwatch-report.pdf"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/settings/status")
def settings_status(
    request: Request,
    session: Session = Depends(get_session),
    user: User = Depends(current_user),
):
    session.execute(text("SELECT 1"))
    settings = request.app.state.settings
    vector = {
        "status": "unavailable",
        "count": None,
        "collection": settings.chroma_collection,
    }
    try:
        vector.update(
            status="available", count=request.app.state.retrieval.store.count()
        )
    except Exception:
        pass
    progress = {}
    path = settings.chroma_persist_dir / f"{settings.chroma_collection}.progress.json"
    try:
        if path.stat().st_size < 65536:
            raw = json.loads(path.read_text())
            progress = {
                key: raw[key]
                for key in (
                    "status",
                    "last_success_at",
                    "finished_at",
                    "scanned",
                    "upserted",
                    "unchanged",
                    "vector_count",
                )
                if key in raw
            }
    except (OSError, ValueError, TypeError):
        pass
    return {
        "database": "connected",
        "vector": vector,
        "index_progress": progress,
        "llm": {
            "provider": settings.llm_provider,
            "model": settings.ollama_model if settings.llm_provider == "ollama" else settings.llm_model,
            "credential_configured": bool(
                settings.llm_provider == "openai" and settings.openai_api_key and settings.openai_api_key.get_secret_value()
            ),
            "live_generation_verified": False,
            "note": "Local Ollama needs no API key. Configuration presence does not verify generation; provider-status performs no inference or paid probe.",
        },
        "read_only": ["database", "vector", "index_progress", "llm"],
        "editable": "Monitoring preferences are stored via PATCH /api/monitoring/preferences; environment configuration requires backend restart.",
    }
