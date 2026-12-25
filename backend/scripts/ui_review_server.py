"""Loopback UI review server; copies PUBLIC intelligence only into an isolated test schema.
Requires TEST_DATABASE_URL. Never creates accounts or writes inventory in the source DB.
"""

import os
from uuid import uuid4

import uvicorn
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

from app.agents.components import RemediationAgent, ResearchAgent, RiskAnalysisAgent
from app.agents.orchestrator import AgentOrchestrator
from app.core.config import Settings
from app.db.models import (
    Base,
    KevEntry,
    MonitoringConfig,
    SyncRun,
    SyncState,
    Vulnerability,
)
from app.db.session import build_engine
from app.main import create_app, with_cors


def main():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        raise SystemExit("An explicit TEST_DATABASE_URL is required.")
    settings = Settings()
    schema = "ui_review_" + uuid4().hex
    admin = create_engine(url)
    with admin.begin() as connection:
        connection.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_engine(url, connect_args={"options": f"-csearch_path={schema}"})
    Base.metadata.create_all(engine)
    source = build_engine(settings.database_url.get_secret_value())
    try:
        with Session(source) as original, Session(engine) as target:
            for model in (Vulnerability, KevEntry, SyncState, SyncRun):
                for row in original.scalars(select(model)):
                    target.add(
                        model(
                            **{
                                column.key: getattr(row, column.key)
                                for column in model.__table__.columns
                            }
                        )
                    )
            target.add(MonitoringConfig(id=1, enabled=False))
            target.commit()
        config = settings.model_copy(
            update={
                "database_url": None,
                "environment": "test",
                "llm_provider": "disabled",
                "embedding_local_files_only": True,
                "cors_origins": ["http://127.0.0.1:5174"],
                "auth_requests_per_minute": 30,
            }
        )
        api = create_app(config)
        api.state.db_engine = engine
        api.state.agents = AgentOrchestrator(
            ResearchAgent(engine, api.state.retrieval, config),
            RiskAnalysisAgent(),
            RemediationAgent(),
            config.agent_timeout_seconds,
        )
        print(
            "ISOLATED UI REVIEW: public intelligence copied; private data will be test-only. Loopback port 8001.",
            flush=True,
        )
        uvicorn.run(
            with_cors(api),
            host="127.0.0.1",
            port=8001,
            log_level="warning",
            proxy_headers=False,
        )
    finally:
        source.dispose()
        engine.dispose()
        with admin.begin() as connection:
            connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin.dispose()


if __name__ == "__main__":
    main()
