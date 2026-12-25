from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.assistant.errors import AssistantError
from app.assistant.ollama import provider_status
from app.assistant.service import chat
from app.db.session import get_session
from app.schemas.assistant import ChatRequest, ChatResponse, ProviderStatus

router = APIRouter(tags=["AI assistant"])


@router.get("/provider-status", response_model=ProviderStatus)
async def assistant_provider_status(request: Request, response: Response):
    # Router-level session auth and the existing limiter protect this local probe.
    response.headers["Cache-Control"] = "no-store"
    with request.app.state.chat_limiter.admit(
        request.client.host if request.client else "local"
    ):
        return await provider_status(request.app.state.settings)


async def assistant_error_handler(_request: Request, exc: AssistantError):
    return JSONResponse(
        status_code=exc.status,
        content={"error": {"code": exc.code, "message": str(exc)}},
        headers={"Retry-After": str(exc.retry_after)} if exc.retry_after else None,
    )


@router.post("/chat", response_model=ChatResponse)
def assistant_chat(
    request: Request,
    body: ChatRequest,
    session: Annotated[Session, Depends(get_session)],
):
    settings = request.app.state.settings
    origin = request.headers.get("origin")
    if origin is not None and origin not in settings.cors_origins:
        raise AssistantError(
            "origin_forbidden", "This browser origin is not allowed.", 403
        )
    with request.app.state.chat_limiter.admit(
        request.client.host if request.client else "local"
    ):
        return chat(
            session,
            request.app.state.retrieval,
            request.app.state.llm_provider,
            body,
            settings,
        )
