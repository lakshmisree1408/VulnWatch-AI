"""Real Alembic round trip isolated from application/public tables."""

from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, text


def test_monitoring_migration_round_trip(db_engine):
    if db_engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL migration verification")
    schema = "migration_" + uuid4().hex
    config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    config.set_main_option(
        "script_location", str(Path(__file__).resolve().parents[1] / "migrations")
    )
    with db_engine.connect() as connection:
        connection.execute(text(f'CREATE SCHEMA "{schema}"'))
        connection.commit()
        connection.execute(text(f'SET search_path TO "{schema}"'))
        connection.commit()
        config.attributes["connection"] = connection
        try:
            command.upgrade(config, "0002")
            connection.execute(
                text(
                    "INSERT INTO software_inventory (id,name) VALUES ('00000000-0000-0000-0000-000000000001','Legacy migration fixture')"
                )
            )
            connection.execute(
                text(
                    "INSERT INTO vulnerabilities (cve_id,description,published_at,last_modified_at,affected_software,source_references,nvd_data) VALUES ('CVE-2099-10000','Labeled migration fixture',now(),now(),'[]','[]','{}')"
                )
            )
            connection.commit()
            command.upgrade(config, "head")
            assert (
                connection.scalar(
                    text("SELECT owner_id IS NULL FROM software_inventory")
                )
                is True
            )
            assert connection.scalar(text("SELECT count(*) FROM vulnerabilities")) == 1
            connection.commit()
            assert "alerts" in inspect(connection).get_table_names(schema=schema)
            assert (
                connection.scalar(
                    text("SELECT enabled FROM monitoring_config WHERE id=1")
                )
                is False
            )
            connection.commit()
            command.check(config)
            connection.commit()
            command.downgrade(config, "0001")
            assert "alerts" not in inspect(connection).get_table_names(schema=schema)
            assert "vulnerabilities" in inspect(connection).get_table_names(
                schema=schema
            )
            connection.commit()
            command.upgrade(config, "head")
            assert (
                connection.scalar(text("SELECT count(*) FROM monitoring_config")) == 1
            )
        finally:
            connection.rollback()
            connection.execute(text("SET search_path TO public"))
            connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
            connection.commit()
