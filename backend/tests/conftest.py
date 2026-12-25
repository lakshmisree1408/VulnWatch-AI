"""Database tests use isolated PostgreSQL schemas when TEST_DATABASE_URL is set.
Without it, SQLite exercises portable query/transaction behavior; PG-only checks skip.
"""

import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.pool import StaticPool

from app.db.models import Base


@pytest.fixture
def db_engine():
    url = os.environ.get("TEST_DATABASE_URL")
    if url:
        # Never create/drop public tables or reset a user's existing database.
        schema = "test_" + uuid4().hex
        admin = create_engine(url)
        with admin.begin() as connection:
            connection.execute(text(f'CREATE SCHEMA "{schema}"'))
        engine = create_engine(url, connect_args={"options": f"-csearch_path={schema}"})
    else:
        engine = create_engine(
            "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
        )
    if not url:

        @event.listens_for(engine, "connect")
        def enable_foreign_keys(connection, _record):
            connection.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)
    try:
        yield engine
    finally:
        engine.dispose()
        if url:
            with admin.begin() as connection:
                connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
            admin.dispose()


@pytest.fixture
def nvd_record():
    return {
        "id": "CVE-2025-10001",
        "published": "2025-01-02T12:00:00.000",
        "lastModified": "2025-01-03T12:00:00.000",
        "vulnStatus": "Analyzed",
        "descriptions": [
            {"lang": "en", "value": "Test-only remote execution in example software"}
        ],
        "metrics": {
            "cvssMetricV31": [
                {
                    "type": "Primary",
                    "source": "nvd@nist.gov",
                    "cvssData": {
                        "baseScore": 9.8,
                        "baseSeverity": "CRITICAL",
                        "vectorString": "test-only",
                    },
                }
            ]
        },
        "configurations": [
            {
                "nodes": [
                    {
                        "operator": "OR",
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:example:test:*:*:*:*:*:*:*:*",
                            }
                        ],
                    }
                ]
            }
        ],
        "references": [
            {"url": "https://example.com/advisory", "tags": ["Vendor Advisory"]}
        ],
    }


@pytest.fixture
def kev_payload():
    return {
        "catalogVersion": "test",
        "dateReleased": "2025-01-04T00:00:00Z",
        "count": 1,
        "vulnerabilities": [
            {
                "cveID": "CVE-2025-10001",
                "dateAdded": "2025-01-04",
                "shortDescription": "Test-only KEV entry",
                "vendorProject": "Example",
                "product": "Test",
                "requiredAction": "Test-only action",
                "dueDate": "2025-01-25",
                "notes": "fixture",
                "knownRansomwareCampaignUse": "Unknown",
            }
        ],
    }


@pytest.fixture(autouse=True)
def offline_network_guard(monkeypatch):
    """Opt-in release verification prevents accidental outbound provider/source requests.
    In-process ASGI clients and fixture-only HTTP transports remain usable.
    """
    if os.environ.get('VULNWATCH_OFFLINE_TESTS')!='1':
        return
    import socket
    def blocked_connect(*_args,**_kwargs):
        raise RuntimeError('Outbound socket connections are disabled during offline verification')
    monkeypatch.setattr(socket.socket,'connect',blocked_connect)
    monkeypatch.setattr(socket,'create_connection',blocked_connect)
