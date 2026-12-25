from fastapi import APIRouter, HTTPException, Request

from app.schemas.agents import AnalysisRequest, AnalysisResponse

router = APIRouter(tags=["deterministic agents"])


@router.post("/analyze", response_model=AnalysisResponse)
async def analyze(request: Request, body: AnalysisRequest):
    if request.app.state.db_engine is None:
        raise HTTPException(503, "Database is not configured.")
    origin = request.headers.get("origin")
    if origin and origin not in request.app.state.settings.cors_origins:
        raise HTTPException(403, "Origin is not allowed.")
    with request.app.state.agent_limiter.admit(
        request.client.host if request.client else "local"
    ):
        return await request.app.state.agents.analyze(body)
