import csv
import io
from unittest.mock import Mock

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.main import with_cors
from app.monitoring.reports import csv_report, pdf_report, report_data, safe_cell
from app.services.normalize import normalize_nvd
from app.services.repository import store_nvd
from tests.auth_helpers import create_feature_app as create_app


def test_empty_reports(db_engine):
    with Session(db_engine) as session:
        data = report_data(session)
    assert data["total_vulnerabilities"] == 0 and data["vulnerabilities"] == []
    assert b"No stored vulnerability" not in csv_report(data)
    assert pdf_report(data).startswith(b"%PDF-")


def test_reports_real_stored_evidence(db_engine, nvd_record):
    nvd_record["descriptions"][0]["value"] = '=FORMULA, "test"\nNo verified fix.'
    with Session(db_engine) as session:
        store_nvd(session, [normalize_nvd(nvd_record)])
        session.commit()
        data = report_data(session)
    assert data["total_vulnerabilities"] == 1 and data["severity_distribution"] == {
        "CRITICAL": 1
    }
    row = data["vulnerabilities"][0]
    assert row["risk"]["priority"] == "P2"
    assert row["remediation"]["guidance"] is None and row["references"][0][
        "url"
    ].startswith("https://nvd.nist.gov/")
    rows = list(csv.reader(io.StringIO(csv_report(data).decode("utf-8-sig"))))
    record = next(row for row in rows if row[0] == "Vulnerability")
    assert record[6].startswith("'=FORMULA,")
    assert "\nNo verified fix." in record[6]
    assert pdf_report(data).startswith(b"%PDF-")


def test_formula_injection_controls():
    for value in ("=SUM(1,2)", "  +10", "-cmd", "@x", "\ttext", "\rtext", "\ntext"):
        assert safe_cell(value).startswith("'")
    assert safe_cell("CVE-2025-10001") == "CVE-2025-10001"
    assert safe_cell(None) == ""


def test_export_and_sanitized_settings_api(db_engine):
    settings = Settings(_env_file=None, llm_provider="openai", openai_api_key="test-only-sentinel-secret")
    api = create_app(settings)
    api.state.db_engine = db_engine
    api.state.retrieval.store = Mock()
    api.state.retrieval.store.count.return_value = 0
    api.state.llm_provider.generate = Mock(
        side_effect=AssertionError("No paid calls allowed")
    )
    with TestClient(with_cors(api)) as client:
        for path, kind in (("pdf", "application/pdf"), ("csv", "text/csv")):
            response = client.get("/api/reports/export." + path)
            assert response.status_code == 200
            assert response.headers["content-type"].startswith(kind)
            assert response.headers["cache-control"] == "no-store"
        assert client.get("/api/reports/summary").json()["total_vulnerabilities"] == 0
        response = client.get("/api/settings/status")
        assert response.status_code == 200
        assert "test-only-sentinel-secret" not in response.text
        assert response.json()["llm"]["credential_configured"] is True
        assert response.json()["llm"]["live_generation_verified"] is False
        assert response.json()["vector"]["count"] == 0
    api.state.llm_provider.generate.assert_not_called()


def test_vector_failure_does_not_hide_other_settings(db_engine):
    api = create_app(Settings(_env_file=None))
    api.state.db_engine = db_engine
    api.state.retrieval.store = Mock()
    api.state.retrieval.store.count.side_effect = RuntimeError("sensitive path")
    with TestClient(with_cors(api)) as client:
        response = client.get("/api/settings/status")
        assert response.status_code == 200
        assert response.json()["vector"]["status"] == "unavailable"
        assert "sensitive path" not in response.text


def test_pdf_advisory_markup_is_literal(db_engine, nvd_record):
    nvd_record["descriptions"][0]["value"] = (
        '<img src="file:///not-readable"/> <link href="https://example.invalid">untrusted</link>'
    )
    with Session(db_engine) as session:
        store_nvd(session, [normalize_nvd(nvd_record)])
        session.commit()
        data = report_data(session)
    assert pdf_report(data).startswith(b"%PDF-")


def test_request_byte_limit_applies_to_inventory(db_engine):
    api = create_app(Settings(_env_file=None, chat_max_body_bytes=8192))
    api.state.db_engine = db_engine
    with TestClient(with_cors(api)) as client:
        response = client.post(
            "/api/software",
            content=b"x" * 8193,
            headers={"Content-Type": "application/json"},
        )
        assert (
            response.status_code == 413
            and response.json()["error"]["code"] == "request_too_large"
        )
