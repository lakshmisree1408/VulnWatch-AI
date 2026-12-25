"""Read-only public-intelligence probe and real services; no authentication bypass or paid calls.
Private API contracts are checked in isolated authenticated integration tests.
"""

import asyncio
import json
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.main import create_app, with_cors
from app.retrieval.search import semantic_search
from app.schemas.agents import AnalysisRequest


def main():
    settings = Settings().model_copy(
        update={"llm_provider": "disabled", "embedding_local_files_only": True}
    )
    api = create_app(settings)
    results = {}
    with TestClient(with_cors(api)) as client:
        for path in (
            "/api/health",
            "/api/vulnerabilities?page_size=2",
            "/api/vulnerabilities/stats",
            "/api/vulnerabilities/kev",
        ):
            response = client.get(path)
            assert response.status_code == 200, (path, response.status_code)
            results[path] = {"status": response.status_code}
        stats = client.get("/api/vulnerabilities/stats").json()
        results["stored_data"] = {
            "cves": stats["total"],
            "stored_kev": stats["kev_count"],
            "severity": stats["severity_distribution"],
        }
        for path in (
            "/api/software",
            "/api/alerts",
            "/api/monitoring/status",
            "/api/monitoring/history",
            "/api/settings/status",
            "/api/reports/summary",
            "/api/reports/export.csv",
            "/api/reports/export.pdf",
            "/api/search/semantic?q=test",
        ):
            response = client.get(path)
            assert response.status_code == 401, (path, response.status_code)
            results[path] = {"anonymous_status": 401}
        response = client.post("/api/assistant/chat", json={"message": "test"})
        assert response.status_code == 401
        results["assistant_anonymous_status"] = 401
        query = "A command injection vulnerability was found in Argo CD Image Updater"
        with Session(api.state.db_engine) as session:
            semantic = semantic_search(session, api.state.retrieval, query, 3)
        result = asyncio.run(
            api.state.agents.analyze(AnalysisRequest(query=query, limit=3))
        )
        assert result.status == "completed" and not result.llm_used
        results["trusted_local_services"] = {
            "semantic_result_count": len(semantic.items),
            "indexed_count": semantic.indexed_count,
            "agent_status": result.status,
            "retrieval": result.research.retrieval.model_dump(),
            "note": "Direct read-only service verification; not an authenticated HTTP probe.",
        }
    results["llm_requests"] = 0
    output = Path(__file__).resolve().parents[3] / "docs/phase7-integration.json"
    output.write_text(json.dumps(results, indent=2))
    print(
        json.dumps(
            {
                "stored_data": results["stored_data"],
                "services": results["trusted_local_services"],
                "llm_requests": 0,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
