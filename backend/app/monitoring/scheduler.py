"""Standalone scheduler. Never imported as a running worker by ASGI/reload processes."""

import argparse
import signal
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.models import MonitoringRun
from app.db.session import build_engine
from app.monitoring.service import preferences, refresh_matches
from app.services.sources import Sources
from app.services.sync import run_sync


@contextmanager
def worker_lock(engine):
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
        if not connection.scalar(text("SELECT pg_try_advisory_lock(869104328)")):
            raise RuntimeError("Another monitoring worker is running.")
        try:
            yield connection
        finally:
            connection.execute(text("SELECT pg_advisory_unlock(869104328)"))


def tick(engine, settings, source_factory=Sources, synchronizer=run_sync, now=None):
    now = now or datetime.now(timezone.utc)
    with Session(engine) as session:
        config = preferences(session)
        config.heartbeat_at = now
        session.commit()
        due = config.next_run_at
        if due and due.tzinfo is None:
            due = due.replace(tzinfo=timezone.utc)
        if not config.enabled:
            return "disabled"
        if due and due > now:
            return "waiting"
        interval = config.interval_seconds
        window = config.sync_window_hours
        index = config.index_after_sync
        run = MonitoringRun(id=str(uuid4()), status="running", details={})
        session.add(run)
        session.commit()
        run_id = run.id
    outcome = "failed"
    details = {}
    error = None
    sources = None
    try:
        sources = source_factory(settings)
        ok = synchronizer(
            engine,
            sources,
            settings.model_copy(update={"sync_window_days": window / 24}),
        )
        with Session(engine) as session:
            details = refresh_matches(session)
            session.commit()
        outcome = "success" if ok else "partial"
        if index:
            from app.retrieval.index import index_records
            from app.retrieval.runtime import RetrievalRuntime

            local = settings.model_copy(update={"embedding_local_files_only": True})
            details["index"] = index_records(engine, RetrievalRuntime(local), local)
    except Exception:
        outcome = "failed"
        error = "Monitoring cycle failed. Check source availability, local model cache, database and synchronization history."
    finally:
        if sources is not None:
            try:
                sources.close()
            except Exception:
                outcome = "failed"
                error = "Source client shutdown failed; review synchronization history before retrying."
        with Session(engine) as session:
            config = preferences(session)
            finish = datetime.now(timezone.utc)
            config.next_run_at = finish + timedelta(seconds=interval)
            if outcome == "success":
                config.last_success_at = finish
            run = session.get(MonitoringRun, run_id)
            run.status = outcome
            run.finished_at = finish
            run.details = details
            run.error = error
            session.commit()
    return outcome


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    settings = Settings()
    if not settings.database_url:
        raise SystemExit("DATABASE_URL is required.")
    engine = build_engine(settings.database_url.get_secret_value())
    stop = threading.Event()
    for code in (signal.SIGINT, signal.SIGTERM):
        signal.signal(code, lambda *_: stop.set())
    try:
        with worker_lock(engine) as guard:
            while not stop.is_set():
                guard.execute(
                    text("SELECT 1")
                )  # Stop if the session holding the singleton lock is lost.
                result = tick(engine, settings)
                print(f"Monitoring: {result}", flush=True)
                if args.once:
                    break
                stop.wait(5)
    except Exception:
        print(
            "Monitoring stopped safely. Check PostgreSQL, migrations and whether another worker owns the singleton lock.",
            flush=True,
        )
        raise SystemExit(1) from None
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
