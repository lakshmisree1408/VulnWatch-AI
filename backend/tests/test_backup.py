"""Only uniquely named disposable databases may be restored or removed here."""

import os
import stat
import subprocess
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.auth.service import new_user, now
from app.db.models import AuthSession, MonitoringConfig, Software, User, Vulnerability
from app.ops.backup import (
    BackupError,
    create_backup,
    execute,
    pg_environment,
    restore_disposable,
    validate_backup,
)
from app.services.normalize import normalize_nvd
from app.services.repository import store_nvd

PG_BIN = Path(os.environ.get("TEST_PG_BIN", "/opt/homebrew/opt/postgresql@17/bin"))


def test_restore_refuses_unsafe_targets_before_any_command(tmp_path):
    for target, confirmation in [
        ("vulnwatch", "vulnwatch"),
        ("postgres", "postgres"),
        ("vulnwatch_restore_test_12345678", "wrong"),
    ]:
        with patch("app.ops.backup.subprocess.run") as run, pytest.raises(BackupError):
            restore_disposable(
                "postgresql+psycopg:///vulnwatch",
                tmp_path / "none",
                target,
                confirmation,
                PG_BIN,
            )
        run.assert_not_called()


def test_child_environment_and_timeout_do_not_expose_secrets(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sentinel-do-not-propagate")
    env = pg_environment("postgresql+psycopg://testuser:testpassword@localhost/example")
    assert env["PGPASSWORD"] == "testpassword" and "OPENAI_API_KEY" not in env
    with (
        patch(
            "app.ops.backup.subprocess.run",
            side_effect=subprocess.TimeoutExpired("pg_dump", 1),
        ),
        pytest.raises(BackupError, match="timed out"),
    ):
        execute(["pg_dump"], env, 1)


def test_invalid_manifest_and_private_directory(tmp_path):
    path = tmp_path / "broken.dump"
    path.write_bytes(b"PGDMP broken")
    with pytest.raises(BackupError, match="manifest"):
        validate_backup(path, PG_BIN)
    directory = tmp_path / "public"
    directory.mkdir(mode=0o755)
    with pytest.raises(BackupError, match="private"):
        create_backup("postgresql+psycopg:///not-used", directory, PG_BIN)


def test_real_backup_and_isolated_restore(tmp_path, nvd_record):
    url = os.environ.get("TEST_DATABASE_URL")
    if not url or not (PG_BIN / "pg_dump").exists():
        pytest.skip(
            "Requires TEST_DATABASE_URL and PostgreSQL utilities; never restores development DB"
        )
    parsed = make_url(url)
    source = "vulnwatch_restore_test_" + uuid4().hex
    target = "vulnwatch_restore_test_" + uuid4().hex
    env = pg_environment(url)
    source_url = parsed.set(database=source).render_as_string(hide_password=False)
    subprocess.run(
        [str(PG_BIN / "createdb"), "--maintenance-db=postgres", "--", source],
        env=env,
        check=True,
        capture_output=True,
    )
    engine = create_engine(source_url)
    try:
        config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
        config.set_main_option(
            "script_location", str(Path(__file__).resolve().parents[1] / "migrations")
        )
        with engine.connect() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
        with Session(engine) as session:
            store_nvd(session, [normalize_nvd(nvd_record)])
            user = new_user("restore_fixture", "test-only-long-password")
            session.add(user)
            session.flush()
            session.add(
                Software(
                    id=str(uuid4()), name="Labeled recovery fixture", owner_id=user.id
                )
            )
            session.add(
                AuthSession(
                    token_hash="a" * 64,
                    user_id=user.id,
                    csrf_token="b" * 43,
                    expires_at=now() + timedelta(hours=1),
                )
            )
            session.get(MonitoringConfig, 1).enabled = True
            session.commit()
        backup = create_backup(source_url, tmp_path / "backups", PG_BIN)
        assert stat.S_IMODE(backup.stat().st_mode) == 0o600
        assert stat.S_IMODE(backup.with_suffix(".dump.json").stat().st_mode) == 0o600
        manifest = validate_backup(backup, PG_BIN, url=source_url)
        assert (
            manifest["counts"]["vulnerabilities"] == 1
            and manifest["counts"]["users"] == 1
        )
        result = restore_disposable(source_url, backup, target, target, PG_BIN)
        assert result["revision"] == "0003" and result["sessions_revoked"]
        restored = create_engine(parsed.set(database=target))
        try:
            with Session(restored) as session:
                assert session.get(
                    Vulnerability, nvd_record["id"]
                ).description.startswith("Test-only")
                assert (
                    session.query(User).count() == 1
                    and session.query(Software).count() == 1
                )
                assert session.query(AuthSession).count() == 0
                assert session.get(MonitoringConfig, 1).enabled is False
        finally:
            restored.dispose()
        with pytest.raises(BackupError):
            restore_disposable(
                source_url, backup, target, target, PG_BIN
            )  # no overwrite
        with Session(engine) as session:
            assert (
                session.query(AuthSession).count() == 1
                and session.get(MonitoringConfig, 1).enabled is True
            )
        with backup.open("ab") as stream:
            stream.write(b"tamper")
        with pytest.raises(BackupError, match="checksum"):
            validate_backup(backup, PG_BIN, url=source_url)
    finally:
        engine.dispose()
        for name in (target, source):
            # Names generated in this test; never user-provided or an application DB.
            subprocess.run(
                [
                    str(PG_BIN / "dropdb"),
                    "--if-exists",
                    "--maintenance-db=postgres",
                    "--",
                    name,
                ],
                env=env,
                check=True,
                capture_output=True,
            )
