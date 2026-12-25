import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import with_cors
from tests.auth_helpers import create_feature_app as create_app


@pytest.fixture
def client():
    api = create_app(Settings(_env_file=None, environment="test"))
    with TestClient(with_cors(api)) as client:
        yield client


def test_health_contract(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "VulnWatch AI",
        "environment": "test",
        "version": "0.1.0",
    }


def test_unknown_route_has_consistent_error(client):
    response = client.get("/api/missing")
    assert response.status_code == 404
    assert response.json() == {"error": {"code": "http_error", "message": "Not Found"}}


def test_allowed_origin(client):
    response = client.get("/api/health", headers={"Origin": "http://localhost:5173"})
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"


def test_disallowed_origin(client):
    response = client.get(
        "/api/health", headers={"Origin": "https://untrusted.example"}
    )
    assert "access-control-allow-origin" not in response.headers


def test_preflight(client):
    response = client.options(
        "/api/health",
        headers={
            "Origin": "http://127.0.0.1:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://127.0.0.1:5173"


def test_configuration_from_environment(monkeypatch):
    monkeypatch.setenv("APP_NAME", "Test service")
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("CORS_ORIGINS", '["https://watch.example"]')
    settings = Settings(_env_file=None)
    assert settings.app_name == "Test service"
    assert settings.environment == "production"
    assert settings.cors_origins == ["https://watch.example"]


def test_validation_error_is_sanitized():
    api = create_app(Settings(_env_file=None))

    @api.get("/test/validation")
    def validation(value: int):
        return {"value": value}

    with TestClient(api) as client:
        response = client.get("/test/validation", params={"value": "secret-input"})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"
    assert "secret-input" not in response.text


def test_unexpected_error_is_sanitized_and_has_cors():
    api = create_app(Settings(_env_file=None))

    @api.get("/test/error")
    def broken():
        raise RuntimeError("sensitive internal detail")

    with TestClient(with_cors(api), raise_server_exceptions=False) as client:
        response = client.get(
            "/test/error", headers={"Origin": "http://localhost:5173"}
        )
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "internal_error"
    assert "sensitive internal detail" not in response.text
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
