"""Real auth integration: NO dependency overrides or weakened password hashing."""

from datetime import timedelta
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.service import digest, now, verify_password
from app.core.config import Settings
from app.db.models import AuthSession, User
from app.main import create_app, with_cors
from app.services.normalize import normalize_nvd
from app.services.repository import store_nvd

PASSWORD = "test-only-long-password-91"


@pytest.fixture
def auth_app(db_engine):
    app = create_app(Settings(_env_file=None))
    app.state.db_engine = db_engine
    app.state.retrieval.store = Mock()
    app.state.retrieval.store.count.return_value = 0
    return app


def start(client):
    data = client.get("/api/auth/session")
    assert data.status_code == 200, data.text
    client.headers.update(
        {"X-CSRF-Token": data.json()["csrf_token"], "Origin": "http://127.0.0.1:5173"}
    )
    return data


def register(client, name="alice"):
    start(client)
    response = client.post(
        "/api/auth/register", json={"username": name, "password": PASSWORD}
    )
    assert response.status_code == 201, response.text
    client.headers["X-CSRF-Token"] = response.json()["csrf_token"]
    return response


def test_password_hash_cookie_rotation_and_logout(auth_app, db_engine):
    with TestClient(with_cors(auth_app)) as client:
        start(client)
        old = client.cookies.get("vulnwatch_session")
        response = register(client)
        assert (
            "HttpOnly" in response.headers["set-cookie"]
            and "SameSite=lax" in response.headers["set-cookie"]
        )
        assert client.cookies.get("vulnwatch_session") != old
        assert response.json()["user"]["is_admin"] is False
        assert client.get("/api/auth/me").json()["username"] == "alice"
        token = client.cookies.get("vulnwatch_session")
        with Session(db_engine) as session:
            user = session.scalar(select(User))
            assert (
                user.password_hash.startswith("$argon2id$")
                and PASSWORD not in user.password_hash
            )
            assert verify_password(
                user.password_hash, PASSWORD
            ) and not verify_password(user.password_hash, "bad-password-123")
            assert (
                session.get(AuthSession, digest(token))
                and session.get(AuthSession, token) is None
            )
        assert client.post("/api/auth/logout").status_code == 204
        assert client.get("/api/software").status_code == 401
        client.cookies.set("vulnwatch_session", token)
        assert client.get("/api/auth/me").status_code == 401


def test_login_invalid_credentials_and_revocation(auth_app, db_engine):
    with TestClient(with_cors(auth_app)) as client:
        register(client)
        client.post("/api/auth/logout")
        start(client)
        for username in ("alice", "missing"):
            response = client.post(
                "/api/auth/login",
                json={"username": username, "password": "invalid-password-123"},
            )
            assert (
                response.status_code == 401
                and response.json()["error"]["message"]
                == "Invalid username or password."
            )
        response = client.post(
            "/api/auth/login", json={"username": "ALICE", "password": PASSWORD}
        )
        assert response.status_code == 200
        client.headers["X-CSRF-Token"] = response.json()["csrf_token"]
        token = client.cookies.get("vulnwatch_session")
        assert client.post("/api/auth/revoke-all").status_code == 204
        client.cookies.set("vulnwatch_session", token)
        assert client.get("/api/auth/me").status_code == 401


def test_expired_and_deactivated_session(auth_app, db_engine):
    with TestClient(with_cors(auth_app)) as client:
        register(client)
        token = client.cookies.get("vulnwatch_session")
        with Session(db_engine) as session:
            value = session.get(AuthSession, digest(token))
            value.expires_at = now() - timedelta(seconds=1)
            session.commit()
        assert client.get("/api/software").status_code == 401
        start(client)
        response = client.post(
            "/api/auth/login", json={"username": "alice", "password": PASSWORD}
        )
        assert response.status_code == 200
        with Session(db_engine) as session:
            user = session.scalar(select(User))
            user.is_active = False
            session.commit()
        assert client.get("/api/auth/me").status_code == 401


def test_csrf_login_and_mutations(auth_app):
    with TestClient(with_cors(auth_app)) as client:
        assert (
            client.post(
                "/api/auth/register", json={"username": "alice", "password": PASSWORD}
            ).status_code
            == 403
        )
        register(client)
        assert (
            client.post(
                "/api/software",
                json={"name": "Protected"},
                headers={"X-CSRF-Token": ""},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/software",
                json={"name": "Protected"},
                headers={"Origin": "https://evil.invalid"},
            ).status_code
            == 403
        )
        assert (
            client.post("/api/software", json={"name": "Protected"}).status_code == 201
        )
        assert (
            client.post(
                "/api/auth/logout", headers={"X-CSRF-Token": "wrong"}
            ).status_code
            == 403
        )


def test_all_private_routes_require_session(auth_app):
    with TestClient(with_cors(auth_app)) as client:
        for path in (
            "/api/software",
            "/api/alerts",
            "/api/reports/summary",
            "/api/reports/export.pdf",
            "/api/reports/export.csv",
            "/api/settings/status",
            "/api/monitoring/status",
            "/api/monitoring/history",
            "/api/search/semantic?q=test",
        ):
            response = client.get(path)
            assert response.status_code == 401, (path, response.status_code)
        assert (
            client.post("/api/agents/analyze", json={"query": "test"}).status_code
            == 401
        )
        assert (
            client.post("/api/assistant/chat", json={"message": "test"}).status_code
            == 401
        )
        assert client.get("/api/health").status_code == 200
        assert client.get("/api/vulnerabilities/stats").status_code == 200


def test_owner_isolation_reports_and_admin(auth_app, db_engine, nvd_record):
    with Session(db_engine) as session:
        store_nvd(session, [normalize_nvd(nvd_record)])
        session.commit()
    with (
        TestClient(with_cors(auth_app)) as alice,
        TestClient(with_cors(auth_app)) as bob,
    ):
        alice_response = register(alice, "alice")
        register(bob, "bob")
        response = alice.post(
            "/api/software",
            json={
                "name": "Alice private",
                "vendor": "example",
                "product": "test",
                "installed_version": "1",
            },
        )
        assert response.status_code == 201, response.text
        key = response.json()["id"]
        assert bob.get("/api/software").json() == []
        for method, body in [("put", {"name": "stolen"}), ("delete", None)]:
            response = getattr(bob, method)(
                f"/api/software/{key}", **({"json": body} if body else {})
            )
            assert response.status_code == 404
        assert bob.get(f"/api/software/{key}/matches").status_code == 404
        alerts = alice.get("/api/alerts").json()
        assert alerts["total"] == 1
        alert_id = alerts["items"][0]["id"]
        assert bob.get("/api/alerts").json()["total"] == 0
        assert (
            bob.patch(f"/api/alerts/{alert_id}", json={"is_read": True}).status_code
            == 404
        )
        assert "Alice private" not in bob.get("/api/reports/summary").text
        assert b"Alice private" not in bob.get("/api/reports/export.csv").content
        assert alice.get("/api/reports/summary").json()["match_total"] == 1
        assert bob.get("/api/reports/summary").json()["match_total"] == 0
        assert (
            bob.patch("/api/monitoring/preferences", json={"enabled": True}).status_code
            == 403
        )
        with Session(db_engine) as session:
            session.get(User, alice_response.json()["user"]["id"]).is_admin = True
            session.commit()
        assert (
            alice.patch(
                "/api/monitoring/preferences", json={"enabled": False}
            ).status_code
            == 200
        )


def test_input_rate_limits_and_no_secret_responses(auth_app):
    with TestClient(with_cors(auth_app)) as client:
        start(client)
        assert (
            client.post(
                "/api/auth/register", json={"username": "alice", "password": "short"}
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/auth/register",
                json={"username": "alice", "password": PASSWORD, "is_admin": True},
            ).status_code
            == 422
        )
        responses = [
            client.post(
                "/api/auth/login", json={"username": "missing", "password": PASSWORD}
            )
            for _ in range(12)
        ]
        assert any(response.status_code == 429 for response in responses)
        assert PASSWORD not in "".join(response.text for response in responses)


def test_production_secure_cookie_and_cors(db_engine):
    app = create_app(
        Settings(
            _env_file=None,
            environment="production",
            cors_origins=["https://watch.example"],
            allowed_hosts=["testserver"],
        )
    )
    app.state.db_engine = db_engine
    with TestClient(with_cors(app), base_url="https://testserver") as client:
        response = client.get("/api/auth/session")
        assert response.status_code == 200
        assert (
            "__Host-vulnwatch_session=" in response.headers["set-cookie"]
            and "; Secure" in response.headers["set-cookie"]
        )
        preflight = client.options(
            "/api/auth/login",
            headers={
                "Origin": "https://watch.example",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "X-CSRF-Token",
            },
        )
        assert preflight.headers["access-control-allow-credentials"] == "true"
    with pytest.raises(ValueError):
        Settings(_env_file=None, environment="production")


def test_revocation_covers_other_browser_sessions(auth_app):
    with (
        TestClient(with_cors(auth_app)) as first,
        TestClient(with_cors(auth_app)) as second,
    ):
        register(first)
        start(second)
        response = second.post(
            "/api/auth/login", json={"username": "alice", "password": PASSWORD}
        )
        assert response.status_code == 200
        second.headers["X-CSRF-Token"] = response.json()["csrf_token"]
        assert second.get("/api/auth/me").status_code == 200
        assert first.post("/api/auth/revoke-all").status_code == 204
        assert second.get("/api/auth/me").status_code == 401


def test_invalid_host_and_database_errors_are_structured(auth_app):
    with TestClient(with_cors(auth_app)) as client:
        response = client.get("/api/health", headers={"Host": "evil.invalid"})
        assert (
            response.status_code == 400
            and response.json()["error"]["code"] == "invalid_host"
        )
    app = create_app(Settings(_env_file=None, database_url=None))
    with TestClient(with_cors(app)) as client:
        response = client.get("/api/auth/session")
        assert response.status_code == 503 and "error" in response.json()
        assert response.headers["x-content-type-options"] == "nosniff"


def test_account_throttling_across_client_addresses(db_engine):
    app = create_app(Settings(_env_file=None, auth_requests_per_minute=2))
    app.state.db_engine = db_engine
    statuses = []
    for index in range(3):
        with TestClient(
            with_cors(app), client=(f"192.0.2.{index + 1}", 5000 + index)
        ) as client:
            start(client)
            statuses.append(
                client.post(
                    "/api/auth/login",
                    json={"username": "same_account", "password": PASSWORD},
                ).status_code
            )
    assert statuses == [401, 401, 429]
