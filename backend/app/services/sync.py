"""Manual, bounded source synchronization. No scheduler or background jobs."""

import argparse
import logging
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from sqlalchemy import text, update
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.models import SyncRun, SyncState
from app.db.session import build_engine
from app.services.normalize import SourceError
from app.services.repository import store_kev, store_nvd
from app.services.sources import Sources

logger = logging.getLogger(__name__)
LOCK_ID = 869104327  # Stable application identifier, not a credential.


def utcnow():
    return datetime.now(timezone.utc)


@contextmanager
def sync_lock(engine):
    # Session-level lock on a dedicated connection survives per-source commits.
    # PostgreSQL releases it automatically if the process/connection dies.
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
        if not connection.scalar(
            text("SELECT pg_try_advisory_lock(:key)"), {"key": LOCK_ID}
        ):
            raise SourceError(
                "Another synchronization is running; try again after it finishes."
            )
        try:
            yield
        finally:
            connection.execute(
                text("SELECT pg_advisory_unlock(:key)"), {"key": LOCK_ID}
            )


def sync_source(
    engine, sources: Sources, name: str, settings: Settings, now=None
) -> int:
    now = now or utcnow()
    with Session(engine) as session:
        run = SyncRun(source=name, status="running", records_processed=0)
        session.add(run)
        session.commit()
        run_id = run.id
    try:
        with Session(engine) as session, session.begin():
            previous = session.get(SyncState, name)
            if name == "nvd":
                # Catch up one bounded window per command, preserving unprocessed backlog.
                cursor = (
                    previous.watermark
                    if previous and previous.watermark
                    else now - timedelta(days=settings.sync_window_days)
                )
                if cursor.tzinfo is None:
                    cursor = cursor.replace(tzinfo=timezone.utc)
                start = cursor - timedelta(minutes=5) if previous else cursor
                end = min(now, start + timedelta(days=settings.sync_window_days))
                if end <= cursor:
                    end = now
                count = store_nvd(session, sources.nvd(start, end))
                watermark, metadata = (
                    end,
                    {"window_start": start.isoformat(), "window_end": end.isoformat()},
                )
                logger.info(
                    "NVD window %s → %s; %s records processed",
                    start.isoformat(),
                    end.isoformat(),
                    count,
                )
            else:
                entries, metadata = sources.kev()
                count = store_kev(session, entries)
                watermark = None
            state = previous or SyncState(source=name)
            state.last_success_at, state.watermark, state.metadata_json = (
                utcnow(),
                watermark,
                metadata,
            )
            session.add(state)
            session.execute(
                update(SyncRun)
                .where(SyncRun.id == run_id)
                .values(status="success", records_processed=count, finished_at=utcnow())
            )
        logger.info(
            "%s synchronization succeeded; %s source records processed", name, count
        )
        return count
    except Exception as exc:
        # Keep failures visible while never persisting driver URLs or API keys in error messages.
        message = (
            str(exc)
            if isinstance(exc, SourceError)
            else "Synchronization failed; check database connectivity and source configuration."
        )
        with Session(engine) as session, session.begin():
            session.execute(
                update(SyncRun)
                .where(SyncRun.id == run_id)
                .values(status="failed", error=message, finished_at=utcnow())
            )
        raise SourceError(message) from None


def run_sync(engine, sources, settings, source="all") -> bool:
    with sync_lock(engine):
        # A previously interrupted process has lost its lock; its run did not complete.
        with Session(engine) as session, session.begin():
            session.execute(
                update(SyncRun)
                .where(SyncRun.status == "running")
                .values(
                    status="failed",
                    error="Previous synchronization was interrupted.",
                    finished_at=utcnow(),
                )
            )
        success = True
        for name in ["nvd", "cisa"] if source == "all" else [source]:
            try:
                sync_source(engine, sources, name, settings)
            except SourceError as exc:
                logger.error("%s: %s", name, exc)
                success = False
        return success


def main():
    parser = argparse.ArgumentParser(
        description="Synchronize bounded NVD updates and the CISA KEV catalog."
    )
    parser.add_argument("--source", choices=["all", "nvd", "cisa"], default="all")
    window = parser.add_mutually_exclusive_group()
    window.add_argument(
        "--days",
        type=int,
        help="Initial lookback / maximum incremental window in days (1–120).",
    )
    window.add_argument(
        "--hours",
        type=int,
        help="Smaller initial lookback / incremental window in hours (1–2880).",
    )
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    settings = Settings()
    if args.days is not None:
        if not 1 <= args.days <= 120:
            parser.error("--days must be between 1 and 120")
        settings.sync_window_days = args.days
    if args.hours is not None:
        if not 1 <= args.hours <= 2880:
            parser.error("--hours must be between 1 and 2880")
        settings.sync_window_days = args.hours / 24
    if settings.database_url is None:
        parser.error(
            "Set DATABASE_URL in backend/.env and run Alembic migrations first."
        )
    engine = build_engine(settings.database_url.get_secret_value())
    sources = Sources(settings)
    try:
        success = run_sync(engine, sources, settings, args.source)
    except SourceError as exc:
        logger.error("%s", exc)
        success = False
    except Exception:
        logger.error(
            "Synchronization could not start. Check PostgreSQL and run alembic upgrade head."
        )
        success = False
    finally:
        sources.close()
        engine.dispose()
    raise SystemExit(0 if success else 1)


if __name__ == "__main__":
    main()
