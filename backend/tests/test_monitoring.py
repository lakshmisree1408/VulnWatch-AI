from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.models import Alert, MonitoringRun, Software, SoftwareMatch, Vulnerability
from app.main import with_cors
from app.monitoring.matching import compare_versions, match_software
from app.monitoring.scheduler import tick, worker_lock
from app.monitoring.service import preferences, refresh_matches
from app.services.normalize import normalize_nvd
from app.services.repository import store_nvd
from tests.auth_helpers import create_feature_app as create_app


def source(record):
    record["configurations"][0]["nodes"][0]["cpeMatch"][0]["versionEndExcluding"] = (
        "2.0"
    )
    return record


def test_version_matching_conservative(nvd_record):
    row = SimpleNamespace(
        affected_software=source(nvd_record)["configurations"], cisa_data=None
    )
    asset = SimpleNamespace(
        vendor="example", product="test", installed_version="1.2", cpe23=None
    )
    assert match_software(asset, row)[0] == "confirmed"
    asset.installed_version = "2.0"
    assert match_software(asset, row) is None
    asset.installed_version = "1.2-beta"
    assert match_software(asset, row)[0] == "unknown"
    asset.installed_version = None
    assert match_software(asset, row)[0] == "unknown"
    asset.vendor = None
    assert match_software(asset, row) is None
    assert compare_versions("1.2", "1.2.0") == 0


def test_compound_negated(nvd_record):
    node = source(nvd_record)["configurations"][0]["nodes"][0]
    node["operator"] = "AND"
    node["cpeMatch"].append(
        {"vulnerable": False, "criteria": "cpe:2.3:o:other:os:*:*:*:*:*:*:*:*"}
    )
    row = SimpleNamespace(affected_software=[node], cisa_data=None)
    asset = SimpleNamespace(
        vendor="example", product="test", installed_version="1", cpe23=None
    )
    assert match_software(asset, row)[0] == "possible"
    node["negate"] = True
    assert match_software(asset, row)[0] == "unknown"


def test_alert_dedup_and_kev_changes(db_engine, nvd_record):
    with Session(db_engine) as session:
        store_nvd(session, [normalize_nvd(source(nvd_record))])
        item = Software(
            id=str(uuid4()),
            name="Fixture",
            vendor="example",
            product="test",
            installed_version="1",
        )
        session.add(item)
        session.flush()
        refresh_matches(session)
        session.commit()
        refresh_matches(session)
        session.commit()
        assert session.scalar(select(func.count()).select_from(Alert)) == 1
        row = session.get(Vulnerability, nvd_record["id"])
        row.is_kev = True
        session.flush()
        refresh_matches(session)
        session.commit()
        assert session.scalar(select(func.count()).select_from(Alert)) == 2
        assert session.scalar(select(Alert).where(Alert.event == "new_kev"))
        row.description += " Changed description"
        session.flush()
        refresh_matches(session)
        session.commit()
        assert session.scalar(select(func.count()).select_from(Alert)) == 3
        item.installed_version = "3"
        session.flush()
        refresh_matches(session)
        session.commit()
        assert session.scalar(select(func.count()).select_from(SoftwareMatch)) == 0


def test_inventory_api_and_validation(db_engine, nvd_record):
    api = create_app(Settings(_env_file=None))
    api.state.db_engine = db_engine
    with Session(db_engine) as session:
        store_nvd(session, [normalize_nvd(source(nvd_record))])
        session.commit()
    with TestClient(with_cors(api)) as client:
        assert client.get("/api/software").json() == []
        assert client.post("/api/software", json={"name": " "}).status_code == 422
        assert (
            client.post("/api/software", json={"name": "x", "vendor": "x"}).status_code
            == 422
        )
        assert (
            client.post(
                "/api/software",
                json={"name": "x"},
                headers={"Origin": "https://evil.invalid"},
            ).status_code
            == 403
        )
        body = {
            "name": "Fixture",
            "vendor": "example",
            "product": "test",
            "installed_version": "1",
        }
        response = client.post("/api/software", json=body)
        assert response.status_code == 201, response.text
        key = response.json()["id"]
        assert (
            client.get(f"/api/software/{key}/matches").json()["items"][0]["status"]
            == "confirmed"
        )
        alerts = client.get("/api/alerts").json()
        assert alerts["total"] == 1
        assert (
            client.patch(
                "/api/alerts/" + alerts["items"][0]["id"], json={"is_read": True}
            ).status_code
            == 200
        )
        assert client.get("/api/alerts?unread_only=true").json()["total"] == 0
        assert (
            client.put(f"/api/software/{key}", json={**body, "name": "Changed"}).json()[
                "name"
            ]
            == "Changed"
        )
        assert (
            client.get("/api/monitoring/status").json()["preferences"]["enabled"]
            is False
        )
        assert (
            client.patch(
                "/api/monitoring/preferences", json={"interval_seconds": 1}
            ).status_code
            == 422
        )
        assert client.post("/api/monitoring/refresh").status_code == 200
        assert client.delete(f"/api/software/{key}").status_code == 204
        assert client.get(f"/api/software/{key}/matches").status_code == 404
        assert client.get("/api/alerts").json()["items"][0]["software_id"] is None


def test_scheduler_disabled_due_failure(db_engine):
    factory = Mock()
    sync = Mock(return_value=True)
    settings = Settings(_env_file=None)
    assert tick(db_engine, settings, factory, sync) == "disabled"
    factory.assert_not_called()
    with Session(db_engine) as session:
        config = preferences(session)
        config.enabled = True
        session.commit()
    assert tick(db_engine, settings, factory, sync) == "success"
    assert sync.call_count == 1
    assert tick(db_engine, settings, factory, sync) == "waiting"
    assert sync.call_count == 1
    with Session(db_engine) as session:
        config = preferences(session)
        config.next_run_at = None
        session.commit()
    sync.side_effect = RuntimeError("secret")
    assert tick(db_engine, settings, factory, sync) == "failed"
    with Session(db_engine) as session:
        run = session.scalar(
            select(MonitoringRun).where(MonitoringRun.status == "failed")
        )
        assert "secret" not in run.error


def test_worker_overlap_lock(db_engine):
    if db_engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL advisory locks")
    with worker_lock(db_engine):
        with pytest.raises(RuntimeError):
            with worker_lock(db_engine):
                pass


@pytest.mark.parametrize(
    "constraint,bound,version,expected",
    [
        ("versionStartIncluding", "1.0", "1.0", "confirmed"),
        ("versionStartExcluding", "1.0", "1.0", None),
        ("versionEndIncluding", "2.0", "2.0", "confirmed"),
        ("versionEndExcluding", "2.0", "2.0", None),
        ("versionEndExcluding", "2.0", "release-x", "unknown"),
    ],
)
def test_range_boundaries(nvd_record, constraint, bound, version, expected):
    entry = nvd_record["configurations"][0]["nodes"][0]["cpeMatch"][0]
    entry[constraint] = bound
    row = SimpleNamespace(
        affected_software=nvd_record["configurations"], cisa_data=None
    )
    asset = SimpleNamespace(
        vendor="example", product="test", installed_version=version, cpe23=None
    )
    result = match_software(asset, row)
    assert (result[0] if result else None) == expected


def test_malformed_cpe_metadata_is_skipped(nvd_record):
    from app.monitoring.matching import parse_cpe

    with pytest.raises(ValueError):
        parse_cpe(None)
    row = SimpleNamespace(
        affected_software=[
            {"nodes": None, "cpeMatch": [{"vulnerable": True, "criteria": None}]}
        ],
        cisa_data="malformed",
    )
    asset = SimpleNamespace(
        vendor="example", product="test", installed_version="1", cpe23=None
    )
    assert match_software(asset, row) is None
