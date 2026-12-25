"""Manual restartable indexing; PostgreSQL stays authoritative. No schema changes."""

import argparse
import fcntl
import json
import logging
import os
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.models import Vulnerability
from app.db.session import build_engine
from app.retrieval.documents import prepare_document
from app.retrieval.errors import RetrievalError
from app.retrieval.runtime import RetrievalRuntime
from app.services.normalize import SourceError
from app.services.sync import sync_lock

logger = logging.getLogger(__name__)


def now():
    return datetime.now(timezone.utc).isoformat()


def write_progress(path: Path, progress: dict):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(progress, indent=2))
    os.replace(temporary, path)


@contextmanager
def indexing_lock(engine, settings: Settings):
    settings.chroma_persist_dir.mkdir(parents=True, exist_ok=True)
    lockfile = settings.chroma_persist_dir / f".{settings.chroma_collection}.index.lock"
    with lockfile.open("a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RetrievalError(
                "Another indexing operation is running for this local collection."
            ) from None
        try:
            # Reuse the Phase 2 source lock to prevent ingestion from changing rows mid-index.
            if engine.dialect.name == "postgresql":
                try:
                    with sync_lock(engine):
                        yield
                except SourceError as exc:
                    raise RetrievalError(str(exc)) from None
            else:
                yield  # SQLite adapter is for isolated tests only.
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def index_records(engine, runtime: RetrievalRuntime, settings: Settings) -> dict:
    with indexing_lock(engine, settings):
        progress_path = (
            settings.chroma_persist_dir / f"{settings.chroma_collection}.progress.json"
        )
        previous = {}
        if progress_path.exists():
            try:
                previous = json.loads(progress_path.read_text())
            except (ValueError, OSError):
                pass
        progress = {
            "status": "running",
            "started_at": now(),
            "last_success_at": previous.get("last_success_at"),
            "scanned": 0,
            "upserted": 0,
            "unchanged": 0,
            "deleted": 0,
            "embedding_signature": runtime.embedder.signature,
            "last_completed_cve": None,
        }
        write_progress(progress_path, progress)
        try:
            # Initialize/check collection before generating any expensive embeddings.
            runtime.store.count()
            with Session(engine) as session:
                after = ""
                while True:
                    rows = session.scalars(
                        select(Vulnerability)
                        .where(Vulnerability.cve_id > after)
                        .order_by(Vulnerability.cve_id)
                        .limit(settings.index_batch_size)
                    ).all()
                    if not rows:
                        break
                    documents = [prepare_document(row) for row in rows]
                    existing = runtime.store.existing([doc.id for doc in documents])
                    changed = [
                        doc
                        for doc in documents
                        if existing.get(doc.id, {}).get("content_hash")
                        != doc.content_hash
                    ]
                    if changed:
                        embeddings = runtime.embedder.encode(
                            [doc.text for doc in changed]
                        )
                        runtime.store.upsert(changed, embeddings)
                    progress["scanned"] += len(documents)
                    progress["upserted"] += len(changed)
                    progress["unchanged"] += len(documents) - len(changed)
                    after = rows[-1].cve_id
                    progress["last_completed_cve"] = after
                    write_progress(progress_path, progress)
                    logger.info(
                        "Index progress: %s scanned, %s upserted, %s unchanged",
                        progress["scanned"],
                        progress["upserted"],
                        progress["unchanged"],
                    )
                    session.expunge_all()
                # Prune only after every PostgreSQL batch has been processed successfully.
                offset = 0
                while ids := runtime.store.ids(offset, settings.index_batch_size):
                    authoritative = set(
                        session.scalars(
                            select(Vulnerability.cve_id).where(
                                Vulnerability.cve_id.in_(ids)
                            )
                        )
                    )
                    stale = [item for item in ids if item not in authoritative]
                    runtime.store.delete(stale)
                    progress["deleted"] += len(stale)
                    offset += len(ids) - len(stale)
            progress.update(
                status="success",
                finished_at=now(),
                last_success_at=now(),
                vector_count=runtime.store.count(),
            )
            write_progress(progress_path, progress)
            return progress
        except Exception as exc:
            message = (
                str(exc)
                if isinstance(exc, RetrievalError)
                else "Indexing failed. Check database connectivity and local storage; retry the command."
            )
            progress.update(status="failed", finished_at=now(), error=message)
            write_progress(progress_path, progress)
            raise RetrievalError(message) from None


def main():
    parser = argparse.ArgumentParser(
        description="Idempotently index PostgreSQL vulnerabilities in local ChromaDB."
    )
    parser.parse_args()
    settings = Settings()
    if not settings.database_url:
        parser.error("Set DATABASE_URL and apply existing migrations first.")
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    engine = build_engine(settings.database_url.get_secret_value())
    try:
        result = index_records(engine, RetrievalRuntime(settings), settings)
        print(json.dumps(result, indent=2))
    except Exception as exc:
        logger.error(
            "%s",
            str(exc)
            if isinstance(exc, RetrievalError)
            else "Indexing could not start. Check PostgreSQL and local configuration.",
        )
        raise SystemExit(1) from None
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
