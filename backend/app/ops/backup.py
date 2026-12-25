"""Private local pg_dump backups; restore is restricted to newly created disposable databases."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from app.core.config import Settings

TABLES = (
    "vulnerabilities",
    "kev_entries",
    "software_inventory",
    "software_matches",
    "alerts",
    "users",
    "sync_states",
    "sync_runs",
    "monitoring_config",
    "monitoring_runs",
)
TARGET = re.compile(r"^vulnwatch_restore_test_[a-z0-9_]{8,40}$")


class BackupError(Exception):
    pass


def tool(name, pg_bin=None):
    candidate = str(Path(pg_bin) / name) if pg_bin else shutil.which(name)
    if not candidate or not Path(candidate).is_file():
        raise BackupError(
            f"{name} unavailable. Supply --pg-bin pointing to your PostgreSQL installation."
        )
    return candidate


def pg_environment(url):
    parsed = make_url(url)
    if parsed.drivername != "postgresql+psycopg" or not parsed.database:
        raise BackupError("A PostgreSQL database URL is required.")
    # Do not propagate API secrets or credentials in command arguments/logs.
    env = {
        key: os.environ[key]
        for key in ("PATH", "HOME", "LANG", "TMPDIR", "SYSTEMROOT")
        if key in os.environ
    }
    values = {
        "PGHOST": parsed.query.get("host", parsed.host or "localhost"),
        "PGPORT": parsed.query.get("port", str(parsed.port or 5432)),
        "PGDATABASE": parsed.database,
        "PGCONNECT_TIMEOUT": "5",
    }
    if parsed.username:
        values["PGUSER"] = parsed.username
    if parsed.password:
        values["PGPASSWORD"] = parsed.password
    for key in ("sslmode", "sslrootcert", "sslcert", "sslkey"):
        if key in parsed.query:
            values["PG" + key.upper()] = parsed.query[key]
    env.update({key: str(value) for key, value in values.items()})
    return env


def execute(args, env, timeout, stdout=None):
    try:
        result = subprocess.run(
            args,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=stdout or subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        if result.returncode:
            raise BackupError(
                f"{Path(args[0]).name} failed. Check PostgreSQL connectivity, permissions and utility/server version compatibility. No existing database was overwritten."
            )
    except subprocess.TimeoutExpired:
        raise BackupError(
            "PostgreSQL utility timed out; incomplete output is not a valid backup."
        ) from None
    except OSError:
        raise BackupError(
            "PostgreSQL utility could not start. Check the configured binary directory."
        ) from None


def checksum(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            value.update(chunk)
    return value.hexdigest()


def counts(connection):
    return {
        name: connection.scalar(text(f'SELECT count(*) FROM public."{name}"'))
        for name in TABLES
    }


def manifest_path(path):
    return path.with_suffix(path.suffix + ".json")


def create_backup(url, directory, pg_bin=None, timeout=300):
    directory = Path(directory).expanduser()
    if directory.is_symlink():
        raise BackupError("Backup directory must not be a symlink.")
    directory = directory.resolve()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.is_symlink() or directory.stat().st_mode & 0o077:
        raise BackupError(
            "Backup directory must be private (chmod 700) and not a symlink."
        )
    destination = (
        directory
        / f"vulnwatch-{datetime.now(timezone.utc):%Y%m%dT%H%M%S%fZ}-{uuid4().hex[:8]}.dump"
    )
    partial = destination.with_suffix(".dump.partial")
    engine = create_engine(url, connect_args={"connect_timeout": 5})
    env = pg_environment(url)
    try:
        with (
            engine.connect().execution_options(
                isolation_level="REPEATABLE READ"
            ) as connection,
            connection.begin(),
        ):
            connection.execute(text("SET TRANSACTION READ ONLY"))
            snapshot = connection.scalar(text("SELECT pg_export_snapshot()"))
            metadata = {
                "format": "postgresql-custom",
                "created_at": datetime.now(timezone.utc).isoformat(),
                "source_database": make_url(url).database,
                "revision": connection.scalar(
                    text("SELECT version_num FROM public.alembic_version")
                ),
                "counts": counts(connection),
                "auth_sessions_policy": "Restores revoke all copied sessions and disable scheduling.",
            }
            with partial.open("xb") as stream:
                os.chmod(partial, 0o600)
                execute(
                    [
                        tool("pg_dump", pg_bin),
                        "--format=custom",
                        "--no-owner",
                        "--no-privileges",
                        f"--snapshot={snapshot}",
                    ],
                    env,
                    timeout,
                    stream,
                )
                stream.flush()
                os.fsync(stream.fileno())
        execute([tool("pg_restore", pg_bin), "--list", str(partial)], env, timeout)
        with partial.open("rb") as stream:
            if partial.stat().st_size < 10 or stream.read(5) != b"PGDMP":
                raise BackupError("Invalid or empty custom-format backup.")
        metadata.update(sha256=checksum(partial), bytes=partial.stat().st_size)
        # Hard-link publication is atomic and fails if the destination already exists.
        os.link(partial, destination)
        partial.unlink()
        with manifest_path(destination).open("x", encoding="utf-8") as stream:
            os.chmod(manifest_path(destination), 0o600)
            json.dump(metadata, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        return destination
    except BackupError:
        raise
    except Exception:
        raise BackupError(
            "Backup failed. Check schema, PostgreSQL permissions and private output storage. Credentials were not logged."
        ) from None
    finally:
        engine.dispose()
        if partial.exists():
            partial.unlink()


def validate_backup(path, pg_bin=None, timeout=300, url=None):
    path = Path(path).expanduser()
    if not path.is_file() or path.is_symlink() or manifest_path(path).is_symlink():
        raise BackupError("Symlinked backups are not accepted.")
    path = path.resolve()
    try:
        if path.is_symlink() or manifest_path(path).stat().st_size > 65536:
            raise ValueError()
        metadata = json.loads(manifest_path(path).read_text())
        if (
            set(metadata.get("counts", {})) != set(TABLES)
            or any(
                type(value) is not int or value < 0
                for value in metadata["counts"].values()
            )
            or not re.fullmatch(
                r"[a-zA-Z0-9_]{1,32}", str(metadata.get("revision", ""))
            )
        ):
            raise ValueError()
        if (
            metadata.get("format") != "postgresql-custom"
            or metadata.get("bytes") != path.stat().st_size
            or metadata.get("sha256") != checksum(path)
        ):
            raise ValueError()
        with path.open("rb") as stream:
            if stream.read(5) != b"PGDMP":
                raise ValueError()
        execute(
            [tool("pg_restore", pg_bin), "--list", str(path)],
            pg_environment(url) if url else {"PATH": os.environ.get("PATH", "")},
            timeout,
        )
        return metadata
    except BackupError:
        raise
    except Exception:
        raise BackupError(
            "Backup or manifest is missing, malformed or checksum validation failed. No restore was attempted."
        ) from None


def restore_disposable(url, path, target, confirmation, pg_bin=None, timeout=300):
    if (
        not TARGET.fullmatch(target)
        or confirmation != target
        or target == make_url(url).database
    ):
        raise BackupError(
            "Restore requires an explicit matching --target-db/--confirm-disposable named vulnwatch_restore_test_<unique suffix>; the source/development database is forbidden."
        )
    metadata = validate_backup(path, pg_bin, timeout, url)
    env = pg_environment(url)
    execute(
        [tool("createdb", pg_bin), "--maintenance-db=postgres", "--", target],
        env,
        timeout,
    )
    # No --clean or DROP exists here. createdb fails if target already exists.
    execute(
        [
            tool("pg_restore", pg_bin),
            "--exit-on-error",
            "--no-owner",
            "--no-privileges",
            f"--dbname={target}",
            str(Path(path).resolve()),
        ],
        env,
        timeout,
    )
    restored = create_engine(
        make_url(url).set(database=target), connect_args={"connect_timeout": 5}
    )
    try:
        with restored.begin() as connection:
            actual = counts(connection)
            revision = connection.scalar(
                text("SELECT version_num FROM public.alembic_version")
            )
            if actual != metadata["counts"] or revision != metadata["revision"]:
                raise BackupError(
                    "Restored schema/count validation failed. Leave this disposable database isolated for investigation."
                )
            connection.execute(text("DELETE FROM public.auth_sessions"))
            connection.execute(
                text(
                    "UPDATE public.monitoring_config SET enabled=false, next_run_at=NULL, heartbeat_at=NULL"
                )
            )
        return {
            "target": target,
            "revision": revision,
            "counts": actual,
            "sessions_revoked": True,
            "scheduler_disabled": True,
        }
    except BackupError:
        raise
    except Exception:
        raise BackupError(
            "Restored database validation failed. Keep the disposable target isolated for investigation; source data was not changed."
        ) from None
    finally:
        restored.dispose()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["create", "validate", "restore-test"])
    parser.add_argument("--directory", type=Path, default=Path(".backups"))
    parser.add_argument("--backup", type=Path)
    parser.add_argument("--pg-bin", type=Path)
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--target-db")
    parser.add_argument("--confirm-disposable")
    args = parser.parse_args()
    if not 5 <= args.timeout <= 3600:
        parser.error("--timeout must be 5–3600 seconds.")
    settings = Settings()
    if not settings.database_url:
        parser.error("DATABASE_URL is required.")
    url = settings.database_url.get_secret_value()
    try:
        if args.action == "create":
            print(
                f"Backup completed: {create_backup(url, args.directory, args.pg_bin, args.timeout)}"
            )
        elif args.backup is None:
            parser.error("--backup is required.")
        elif args.action == "validate":
            validate_backup(args.backup, args.pg_bin, args.timeout, url)
            print(
                "Archive, manifest and checksum validated. A test restore is required to verify recoverability."
            )
        elif not args.target_db or not args.confirm_disposable:
            parser.error("Both explicit target and confirmation are required.")
        else:
            print(
                json.dumps(
                    restore_disposable(
                        url,
                        args.backup,
                        args.target_db,
                        args.confirm_disposable,
                        args.pg_bin,
                        args.timeout,
                    ),
                    indent=2,
                )
            )
    except BackupError as exc:
        parser.exit(1, str(exc) + "\n")
    except Exception:
        parser.exit(
            1,
            "Operational command failed. Check local PostgreSQL, archive permissions and configuration. No credentials were logged.\n",
        )


if __name__ == "__main__":
    main()
