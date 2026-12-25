from copy import deepcopy
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.models import KevEntry, SyncRun, SyncState, Vulnerability
from app.main import with_cors
from app.services.normalize import SourceError, normalize_nvd, parse_kev, timestamp
from app.services.repository import store_kev, store_nvd
from app.services.sync import run_sync, sync_lock, sync_source
from tests.auth_helpers import create_feature_app as create_app


@pytest.fixture
def api(db_engine):
    application = create_app(Settings(_env_file=None, database_url=None))
    application.state.db_engine = db_engine
    with TestClient(with_cors(application)) as client:
        yield client


def seed(engine, record, count=3):
    rows = []
    for index in range(count):
        data = deepcopy(record)
        data["id"] = f"CVE-2025-{10001 + index}"
        data["published"] = f"2025-01-{index + 2:02}T12:00:00.000"
        if index == 1:
            data["metrics"] = {}
        if index == 2:
            data["descriptions"][0]["value"] = "Test-only local denial of service"
        rows.append(normalize_nvd(data))
    with Session(engine) as session, session.begin():
        store_nvd(session, rows)


def test_empty_database_and_static_routes(api):
    page = api.get("/api/vulnerabilities").json()
    assert page == {
        "items": [],
        "total": 0,
        "page": 1,
        "page_size": 20,
        "total_pages": 0,
    }
    stats = api.get("/api/vulnerabilities/stats")
    assert stats.status_code == 200
    assert stats.json()["total"] == stats.json()["kev_count"] == 0
    assert stats.json()["kev_catalog_count"] == 0
    assert all(count == 0 for count in stats.json()["severity_distribution"].values())
    assert api.get("/api/vulnerabilities/kev").json()["items"] == []


def test_catalog_size_is_separate_from_stored_overlap(api, db_engine, nvd_record, kev_payload):
    # Labeled fixtures exercise one cached-only entry and one matching NVD row.
    with Session(db_engine) as session, session.begin():
        store_kev(session, parse_kev(kev_payload))
    cached_only = api.get("/api/vulnerabilities/stats").json()
    assert cached_only["kev_catalog_count"] == 1
    assert cached_only["total"] == cached_only["kev_count"] == 0
    with Session(db_engine) as session, session.begin():
        store_nvd(session, [normalize_nvd(nvd_record)])
    matched = api.get("/api/vulnerabilities/stats").json()
    assert matched["kev_catalog_count"] == matched["kev_count"] == matched["total"] == 1
    # Existing response fields and routes keep their original meanings.
    assert api.get("/api/vulnerabilities/kev").json()["total"] == 1


def test_pagination_sort_and_detail(api, db_engine, nvd_record):
    seed(db_engine, nvd_record)
    page1 = api.get("/api/vulnerabilities?page_size=2").json()
    page2 = api.get("/api/vulnerabilities?page_size=2&page=2").json()
    assert page1["total"] == 3 and page1["total_pages"] == 2
    assert len(page1["items"]) == 2 and len(page2["items"]) == 1
    assert page1["items"][0]["cve_id"] == "CVE-2025-10003"
    assert (
        api.get("/api/vulnerabilities?sort=published_asc").json()["items"][0]["cve_id"]
        == "CVE-2025-10001"
    )
    detail = api.get("/api/vulnerabilities/CVE-2025-10001").json()
    assert detail["nvd_data"] == nvd_record
    assert detail["affected_software"] == nvd_record["configurations"]
    assert api.get("/api/vulnerabilities/CVE-2025-99999").status_code == 404
    assert api.get("/api/vulnerabilities?page=100").json()["items"] == []


def test_search_filter_and_kev(api, db_engine, nvd_record, kev_payload):
    seed(db_engine, nvd_record)
    with Session(db_engine) as session, session.begin():
        store_kev(session, parse_kev(kev_payload))
    for query, expected in [
        ("search=cve-2025-10001", 1),
        ("search=remote", 2),
        ("severity=CRITICAL", 2),
        ("severity=UNKNOWN", 1),
        ("kev=true", 1),
        ("kev=false", 2),
        ("severity=UNKNOWN&kev=true", 0),
        ("search=%25", 0),
        ("search=%27", 0),
    ]:
        assert api.get("/api/vulnerabilities?" + query).json()["total"] == expected
    assert api.get("/api/vulnerabilities/kev").json()["total"] == 1
    stats = api.get("/api/vulnerabilities/stats").json()
    assert stats["total"] == 3 and stats["kev_count"] == 1
    assert stats["severity_distribution"]["UNKNOWN"] == 1


@pytest.mark.parametrize(
    "query",
    [
        "page=0",
        "page_size=101",
        "severity=invalid",
        "kev=perhaps",
        "sort=invalid",
        "search=" + "a" * 201,
    ],
)
def test_query_validation(api, query):
    response = api.get("/api/vulnerabilities?" + query)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


def test_malformed_cve_validation(api):
    assert api.get("/api/vulnerabilities/invalid-cve").status_code == 422


def test_unconfigured_database_leaves_health_available():
    with TestClient(
        with_cors(create_app(Settings(_env_file=None, database_url=None)))
    ) as client:
        assert client.get("/api/health").status_code == 200
        response = client.get("/api/vulnerabilities")
        assert response.status_code == 503
        assert "Database is not configured" in response.json()["error"]["message"]


def test_duplicate_prevention_and_idempotency(db_engine, nvd_record, kev_payload):
    record = normalize_nvd(nvd_record)
    with Session(db_engine) as session, session.begin():
        store_nvd(session, [record, record])
        store_kev(session, parse_kev(kev_payload))
    with Session(db_engine) as session:
        before = session.get(Vulnerability, record["cve_id"]).updated_at
    with Session(db_engine) as session, session.begin():
        store_nvd(session, [record])
        store_kev(session, parse_kev(kev_payload))
    with Session(db_engine) as session:
        row = session.get(Vulnerability, record["cve_id"])
        assert session.scalar(select(func.count()).select_from(Vulnerability)) == 1
        assert session.scalar(select(func.count()).select_from(KevEntry)) == 1
        assert row.is_kev and row.cisa_data["dueDate"] == "2025-01-25"
        assert row.updated_at == before


def test_cached_kev_matches_later_nvd_import(db_engine, nvd_record, kev_payload):
    with Session(db_engine) as session, session.begin():
        store_kev(session, parse_kev(kev_payload))
        store_nvd(session, [normalize_nvd(nvd_record)])
    with Session(db_engine) as session:
        assert session.get(Vulnerability, nvd_record["id"]).is_kev


def test_catalog_removal_clears_only_after_valid_catalog(
    db_engine, nvd_record, kev_payload
):
    with Session(db_engine) as session, session.begin():
        store_nvd(session, [normalize_nvd(nvd_record)])
        store_kev(session, parse_kev(kev_payload))
    kev_payload["vulnerabilities"][0]["cveID"] = "CVE-2025-99999"
    with Session(db_engine) as session, session.begin():
        store_kev(session, parse_kev(kev_payload))
    with Session(db_engine) as session:
        row = session.get(Vulnerability, nvd_record["id"])
        assert not row.is_kev and row.cisa_data is None and row.kev_date_added is None


def test_sync_idempotency_and_incremental_watermark(db_engine, nvd_record, kev_payload):
    sources = Mock()
    sources.nvd.return_value = [normalize_nvd(nvd_record)]
    sources.kev.return_value = (parse_kev(kev_payload), {"catalogVersion": "test"})
    settings = Settings(_env_file=None)
    now = datetime(2025, 1, 5, tzinfo=timezone.utc)
    sync_source(db_engine, sources, "nvd", settings, now)
    sync_source(db_engine, sources, "cisa", settings, now)
    sync_source(db_engine, sources, "nvd", settings, now + timedelta(hours=1))
    sync_source(db_engine, sources, "cisa", settings, now + timedelta(hours=1))
    start, end = sources.nvd.call_args.args
    assert start == now - timedelta(minutes=5)
    assert end == now + timedelta(hours=1)
    with Session(db_engine) as session:
        assert session.scalar(select(func.count()).select_from(Vulnerability)) == 1
        assert timestamp(session.get(SyncState, "nvd").watermark.isoformat()) == end
        assert (
            session.scalar(
                select(func.count())
                .select_from(SyncRun)
                .where(SyncRun.status == "success")
            )
            == 4
        )


def test_failed_sync_preserves_checkpoint_and_catalog(db_engine, kev_payload):
    settings = Settings(_env_file=None)
    sources = Mock()
    sources.kev.return_value = (parse_kev(kev_payload), {})
    sync_source(db_engine, sources, "cisa", settings)
    sources.kev.side_effect = SourceError("Malformed catalog")
    with pytest.raises(SourceError):
        sync_source(db_engine, sources, "cisa", settings)
    sources.nvd.side_effect = SourceError("NVD page safety cap reached")
    with pytest.raises(SourceError):
        sync_source(db_engine, sources, "nvd", settings)
    with Session(db_engine) as session:
        assert session.get(SyncState, "nvd") is None
        assert session.get(SyncState, "cisa") is not None
        assert session.scalar(select(func.count()).select_from(KevEntry)) == 1
        assert (
            session.scalar(
                select(func.count())
                .select_from(SyncRun)
                .where(SyncRun.status == "failed")
            )
            == 2
        )


def test_database_transaction_rolls_back_entire_window(db_engine, nvd_record):
    sources = Mock()
    sources.nvd.return_value = [
        normalize_nvd(nvd_record),
        {"cve_id": "invalid-internal-record"},
    ]
    with pytest.raises(SourceError):
        sync_source(db_engine, sources, "nvd", Settings(_env_file=None))
    with Session(db_engine) as session:
        assert session.scalar(select(func.count()).select_from(Vulnerability)) == 0
        assert session.get(SyncState, "nvd") is None


def test_postgres_overlap_lock_and_release(db_engine):
    if db_engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL required for advisory-lock verification")
    with sync_lock(db_engine):
        with pytest.raises(SourceError, match="Another synchronization"):
            with sync_lock(db_engine):
                pass
    with sync_lock(db_engine):
        pass


def test_sources_fail_independently(db_engine, kev_payload):
    if db_engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL required for job lock")
    sources = Mock()
    sources.nvd.side_effect = SourceError("Source unavailable")
    sources.kev.return_value = (parse_kev(kev_payload), {})
    assert not run_sync(db_engine, sources, Settings(_env_file=None))
    with Session(db_engine) as session:
        assert session.get(SyncState, "cisa") is not None
        assert session.get(SyncState, "nvd") is None


def test_incremental_update_does_not_overwrite_newer_record(db_engine, nvd_record):
    original = normalize_nvd(nvd_record)
    newer = deepcopy(nvd_record)
    newer["lastModified"] = "2025-01-10T00:00:00Z"
    newer["descriptions"][0]["value"] = "Updated test-only description"
    with Session(db_engine) as session, session.begin():
        store_nvd(session, [original])
    with Session(db_engine) as session, session.begin():
        store_nvd(session, [normalize_nvd(newer)])
        store_nvd(session, [original])
    with Session(db_engine) as session:
        row = session.get(Vulnerability, newer["id"])
        assert row.description == "Updated test-only description"
        assert row.nvd_data == newer


def test_bounded_backlog_preserves_unprocessed_interval(db_engine):
    now = datetime(2025, 2, 1, tzinfo=timezone.utc)
    old = now - timedelta(days=10)
    with Session(db_engine) as session, session.begin():
        session.add(
            SyncState(
                source="nvd", watermark=old, last_success_at=old, metadata_json={}
            )
        )
    sources = Mock()
    sources.nvd.return_value = []
    sync_source(
        db_engine, sources, "nvd", Settings(_env_file=None, sync_window_days=1), now
    )
    start, end = sources.nvd.call_args.args
    assert start == old - timedelta(minutes=5)
    assert end == start + timedelta(days=1)
    assert end < now
