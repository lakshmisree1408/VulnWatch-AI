"""Real HTTP smoke check against the running, generation-disabled localhost app.

Adds one distinctly named verification account and hypothetical inventory record;
retains them rather than deleting anything. Never collects sources or calls an LLM.
"""

import json
import secrets
import sys
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))


def main():
    import httpx2 as httpx
    from sqlalchemy import create_engine
    from app.core.config import Settings
    from app.demo import example_inventory

    settings = Settings()
    if settings.llm_provider != "disabled" or not settings.database_url:
        raise RuntimeError("Configure generation disabled and PostgreSQL before verification.")
    report = {"checks": {}, "llm_calls": 0, "source_sync_calls": 0, "data_policy": "New verification account and hypothetical inventory retained; existing records not deleted."}
    output = ROOT / "docs/localhost/live-api-verification.json"
    checks = report["checks"]
    try:
        with httpx.Client(base_url="http://127.0.0.1:8000", timeout=90, trust_env=False, follow_redirects=False) as client:
            def request(method, path, expected=200, **kwargs):
                response = client.request(method, path, **kwargs)
                if response.status_code != expected:
                    raise RuntimeError(f"{method} {path} returned {response.status_code}, expected {expected}.")
                return response

            request("GET", "/api/health")
            checks["health"] = "passed"
            stats = request("GET", "/api/vulnerabilities/stats").json()
            assert stats["total"] > 0 and sum(stats["severity_distribution"].values()) == stats["total"]
            checks["overview"] = {"status": "passed", "stored_cves": stats["total"]}
            request("GET", "/api/software", expected=401)
            checks["protected_routes"] = "passed"
            username, password = "local_check_" + uuid4().hex[:12], secrets.token_urlsafe(24)

            def bootstrap():
                session = request("GET", "/api/auth/session").json()
                client.headers.update({"Origin": "http://127.0.0.1:5173", "X-CSRF-Token": session["csrf_token"]})

            bootstrap()
            registered = request("POST", "/api/auth/register", 201, json={"username": username, "password": password}).json()
            client.headers["X-CSRF-Token"] = registered["csrf_token"]
            request("POST", "/api/auth/logout", 204)
            bootstrap()
            logged_in = request("POST", "/api/auth/login", json={"username": username, "password": password}).json()
            client.headers["X-CSRF-Token"] = logged_in["csrf_token"]
            request("GET", "/api/auth/me")
            checks["registration_login_logout"] = "passed"
            status = request("GET", "/api/assistant/provider-status").json()
            assert status["provider"] == "disabled" and status["status"] == "disabled"
            checks["generation_disabled"] = "passed"

            page = request("GET", "/api/vulnerabilities", params={"page_size": 5}).json()
            cve = page["items"][0]["cve_id"]
            detail = request("GET", "/api/vulnerabilities/" + cve).json()
            assert detail["cve_id"] == cve
            exact = request("GET", "/api/vulnerabilities", params={"search": cve}).json()
            keyword = request("GET", "/api/vulnerabilities", params={"search": "SQL injection"}).json()
            assert exact["total"] == 1 and keyword["total"] > 0
            checks["explorer_keyword_detail"] = {"status": "passed", "keyword_results": keyword["total"]}
            semantic = request("GET", "/api/search/semantic", params={"q": "SQL injection vulnerabilities", "limit": 3}).json()
            assert semantic["items"]
            checks["semantic"] = {"status": "passed", "returned": len(semantic["items"]), "indexed_count": semantic["indexed_count"]}
            analysis = request("POST", "/api/agents/analyze", json={"query": "SQL injection vulnerabilities"}).json()
            metadata = analysis["research"]["retrieval"]
            assert analysis["status"] == "completed" and not metadata["degraded"]
            assert metadata["keyword_candidates"] > 0 and metadata["semantic_candidates"] > 0
            checks["hybrid_and_deterministic_agents"] = {"status": "passed", "workflow": analysis["status"], "retrieval": metadata}
            # Exercise disabled error handling with evidence, never a model invocation.
            disabled = request("POST", "/api/assistant/chat", 503, json={"message": "Explain " + cve}).json()
            assert disabled["error"]["code"] == "provider_not_configured"
            checks["assistant_disabled_error"] = "passed"

            engine = create_engine(settings.database_url.get_secret_value(), connect_args={"connect_timeout": 5})
            try:
                sample = example_inventory(engine)
            finally:
                engine.dispose()
            if not sample:
                raise RuntimeError("Stored records have no usable product metadata for a hypothetical inventory example.")
            payload = {**sample["payload"], "name": "EVALUATION hypothetical installation"}
            software = request("POST", "/api/software", 201, json=payload).json()
            request("PUT", "/api/software/" + software["id"], json=payload)
            assert any(item["id"] == software["id"] for item in request("GET", "/api/software").json())
            matches = request("GET", "/api/software/" + software["id"] + "/matches").json()
            assert matches["items"]
            before = request("GET", "/api/alerts").json()
            assert before["total"] > 0
            request("POST", "/api/monitoring/refresh")
            request("POST", "/api/monitoring/refresh")
            after = request("GET", "/api/alerts").json()
            assert before["total"] == after["total"]
            monitor = request("GET", "/api/monitoring/status").json()
            request("GET", "/api/monitoring/history")
            checks["inventory_matching_alert_dedup"] = {"status": "passed", "matches": len(matches["items"]), "alerts": after["total"], "inventory_note": sample["note"]}
            checks["monitoring_status"] = {"status": "passed", "enabled": monitor["preferences"]["enabled"], "worker_started": False}
            report_data = request("GET", "/api/reports/summary").json()
            assert report_data["total_vulnerabilities"] == stats["total"]
            pdf = request("GET", "/api/reports/export.pdf")
            csv = request("GET", "/api/reports/export.csv")
            assert pdf.content.startswith(b"%PDF-") and "text/csv" in csv.headers["content-type"]
            checks["reports"] = {"status": "passed", "pdf_bytes": len(pdf.content), "csv_bytes": len(csv.content)}
            services = request("GET", "/api/settings/status").json()
            assert services["database"] == "connected" and services["llm"]["provider"] == "disabled"
            assert services["vector"]["status"] == "available"
            checks["settings"] = {"status": "passed", "vector_count": services["vector"]["count"]}
            request("POST", "/api/auth/logout", 204)
            request("GET", "/api/software", expected=401)
            report["status"] = "passed"
    except Exception as error:
        report["status"] = "failed"
        report["failure"] = str(error) if isinstance(error, (RuntimeError, AssertionError)) else type(error).__name__
        raise
    finally:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"Local API verification failed ({type(error).__name__}); see the sanitized report.", file=sys.stderr)
        sys.exit(1)
