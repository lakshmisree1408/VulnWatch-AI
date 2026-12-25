from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from starlette.middleware.cors import CORSMiddleware as CorsApp
from starlette.types import ASGIApp

from app.agents.components import RemediationAgent, ResearchAgent, RiskAnalysisAgent
from app.agents.orchestrator import AgentOrchestrator
from app.api.agents import router as agents_router
from app.api.assistant import assistant_error_handler
from app.api.assistant import router as assistant_router
from app.api.auth import router as auth_router
from app.api.health import router as health_router
from app.api.monitoring import router as monitoring_router
from app.api.platform import router as platform_router
from app.api.semantic import router as semantic_router
from app.api.vulnerabilities import router as vulnerabilities_router
from app.assistant.controls import ChatBodyLimit, ChatLimiter
from app.assistant.errors import AssistantError
from app.assistant.providers import create_provider
from app.auth.headers import SecurityHeaders, StructuredHostGuard
from app.auth.service import current_user
from app.core.config import Settings
from app.core.errors import register_error_handlers
from app.db.session import build_engine
from app.retrieval.runtime import RetrievalRuntime


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    engine = (
        build_engine(settings.database_url.get_secret_value())
        if settings.database_url
        else None
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        api.state.llm_provider.close()
        if engine is not None:
            engine.dispose()

    api = FastAPI(
        title=settings.app_name, version="0.1.0", debug=False, lifespan=lifespan
    )
    api.add_middleware(StructuredHostGuard, allowed_hosts=settings.allowed_hosts)
    api.state.auth_limiter = ChatLimiter(
        settings.model_copy(
            update={
                "chat_requests_per_minute": settings.auth_requests_per_minute,
                "chat_global_requests_per_minute": 100,
            }
        )
    )
    api.state.auth_account_limiter = ChatLimiter(
        settings.model_copy(
            update={
                "chat_requests_per_minute": settings.auth_requests_per_minute,
                "chat_global_requests_per_minute": 100,
            }
        )
    )
    api.state.db_engine = engine
    api.state.settings = settings
    api.state.retrieval = RetrievalRuntime(settings)
    agent_runtime = (
        api.state.retrieval
        if settings.embedding_local_files_only
        else RetrievalRuntime(
            settings.model_copy(update={"embedding_local_files_only": True})
        )
    )
    api.state.agents = AgentOrchestrator(
        ResearchAgent(engine, agent_runtime, settings),
        RiskAnalysisAgent(),
        RemediationAgent(),
        settings.agent_timeout_seconds,
    )
    api.state.agent_limiter = ChatLimiter(settings)
    api.state.llm_provider = create_provider(settings)
    api.state.chat_limiter = ChatLimiter(settings)
    api.add_exception_handler(AssistantError, assistant_error_handler)
    api.include_router(health_router, prefix="/api")
    api.include_router(auth_router, prefix="/api/auth")
    api.include_router(
        monitoring_router, prefix="/api", dependencies=[Depends(current_user)]
    )
    api.include_router(
        platform_router, prefix="/api", dependencies=[Depends(current_user)]
    )
    api.include_router(vulnerabilities_router, prefix="/api/vulnerabilities")
    api.include_router(
        semantic_router, prefix="/api/search", dependencies=[Depends(current_user)]
    )
    api.include_router(
        assistant_router, prefix="/api/assistant", dependencies=[Depends(current_user)]
    )
    api.include_router(
        agents_router, prefix="/api/agents", dependencies=[Depends(current_user)]
    )
    register_error_handlers(api)
    return api


def with_cors(api: FastAPI) -> ASGIApp:
    # Wrap the whole app so even unhandled errors include CORS headers.
    return CorsApp(
        SecurityHeaders(ChatBodyLimit(api, api.state.settings.chat_max_body_bytes)),
        allow_origins=api.state.settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Accept", "Content-Type", "X-CSRF-Token"],
    )


app = with_cors(create_app())
