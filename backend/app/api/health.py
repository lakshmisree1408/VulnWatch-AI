from typing import Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel

router = APIRouter()


class HealthResponse(BaseModel):
    status: Literal["ok"] = "ok"
    service: str
    environment: str
    version: str


@router.get("/health", response_model=HealthResponse, tags=["health"])
def health(request: Request) -> HealthResponse:
    """API liveness only; no database or advisory sources are connected yet."""
    settings = request.app.state.settings
    return HealthResponse(
        service=settings.app_name,
        environment=settings.environment,
        version=request.app.version,
    )
