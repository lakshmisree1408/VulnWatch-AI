"""Idempotent, bounded-batch writes. The caller owns the source transaction."""

from datetime import date

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from app.db.models import KevEntry, Vulnerability
from app.services.normalize import timestamp

BATCH_SIZE = 200


def insert_for(session: Session, model):
    # SQLite is only a lightweight test adapter. Production requires PostgreSQL.
    return (
        pg_insert if session.get_bind().dialect.name == "postgresql" else sqlite_insert
    )(model)


def store_nvd(session: Session, records: list[dict]) -> int:
    unique = {}
    for record in records:
        previous = unique.get(record["cve_id"])
        if (
            previous is None
            or record["last_modified_at"] >= previous["last_modified_at"]
        ):
            unique[record["cve_id"]] = record
    data = list(unique.values())
    for offset in range(0, len(data), BATCH_SIZE):
        batch = data[offset : offset + BATCH_SIZE]
        ids = [record["cve_id"] for record in batch]
        existing = {
            row.cve_id: row
            for row in session.scalars(
                select(Vulnerability).where(Vulnerability.cve_id.in_(ids))
            )
        }
        kev = {
            row.cve_id: row
            for row in session.scalars(select(KevEntry).where(KevEntry.cve_id.in_(ids)))
        }
        values = []
        for record in batch:
            row = existing.get(record["cve_id"])
            if row and (
                row.nvd_data == record["nvd_data"]
                or timestamp(row.nvd_data["lastModified"]) > record["last_modified_at"]
            ):
                continue
            entry = kev.get(record["cve_id"])
            values.append(
                {
                    **record,
                    "is_kev": entry is not None,
                    "kev_date_added": entry.date_added if entry else None,
                    "cisa_data": entry.source_data if entry else None,
                }
            )
        if values:
            statement = insert_for(session, Vulnerability).values(values)
            session.execute(
                statement.on_conflict_do_update(
                    index_elements=[Vulnerability.cve_id],
                    set_={
                        **{
                            key: getattr(statement.excluded, key)
                            for key in values[0]
                            if key != "cve_id"
                        },
                        "updated_at": func.now(),
                    },
                )
            )
            session.expire_all()
    return len(records)


def store_kev(session: Session, entries: dict[str, dict]) -> int:
    # Only called after the entire catalog passes validation.
    session.execute(delete(KevEntry).where(KevEntry.cve_id.not_in(list(entries))))
    data = list(entries.items())
    for offset in range(0, len(data), BATCH_SIZE):
        batch = data[offset : offset + BATCH_SIZE]
        existing = {
            row.cve_id: row
            for row in session.scalars(
                select(KevEntry).where(KevEntry.cve_id.in_([key for key, _ in batch]))
            )
        }
        values = [
            {
                "cve_id": key,
                "date_added": date.fromisoformat(source["dateAdded"]),
                "source_data": source,
            }
            for key, source in batch
            if key not in existing or existing[key].source_data != source
        ]
        if values:
            statement = insert_for(session, KevEntry).values(values)
            session.execute(
                statement.on_conflict_do_update(
                    index_elements=[KevEntry.cve_id],
                    set_={
                        "date_added": statement.excluded.date_added,
                        "source_data": statement.excluded.source_data,
                    },
                )
            )
            session.expire_all()
    # Only inspect current/previous KEV members; avoid scanning all stored NVD payloads.
    rows = session.scalars(
        select(Vulnerability).where(
            (Vulnerability.is_kev.is_(True)) | (Vulnerability.cve_id.in_(list(entries)))
        )
    )
    for row in rows:
        entry = entries.get(row.cve_id)
        new_date = date.fromisoformat(entry["dateAdded"]) if entry else None
        if (
            row.is_kev != (entry is not None)
            or row.cisa_data != entry
            or row.kev_date_added != new_date
        ):
            row.is_kev, row.kev_date_added, row.cisa_data = (
                entry is not None,
                new_date,
                entry,
            )
    return len(entries)
