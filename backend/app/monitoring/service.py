"""Transactional, evidence-backed local matching and persistent alert reconciliation."""

import hashlib
import json
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import HTTPException
from sqlalchemy import select, text

from app.assistant.validation import references
from app.db.models import (
    Alert,
    MonitoringConfig,
    Software,
    SoftwareMatch,
    Vulnerability,
)
from app.monitoring.matching import match_software


def preferences(session):
    value = session.get(MonitoringConfig, 1)
    if value is None:
        value = MonitoringConfig(id=1)
        session.add(value)
        session.flush()
    return value


def refresh_matches(session, software_ids=None, owner_id=None):
    if session.bind.dialect.name == "postgresql" and not session.scalar(
        text("SELECT pg_try_advisory_xact_lock(869104330)")
    ):
        raise HTTPException(409, "Another matching operation is running.")
    query = select(Software)
    if owner_id is not None:
        query = query.where(Software.owner_id == owner_id)
    if software_ids is not None:
        query = query.where(Software.id.in_(software_ids))
    assets = list(session.scalars(query))
    total = 0
    for asset in assets:
        existing = {
            item.cve_id: item
            for item in session.scalars(
                select(SoftwareMatch).where(SoftwareMatch.software_id == asset.id)
            )
        }
        seen = set()
        for row in session.scalars(
            select(Vulnerability).execution_options(yield_per=100)
        ):
            result = match_software(asset, row)
            if result is None:
                continue
            status, reason, evidence = result
            seen.add(row.cve_id)
            total += 1
            snapshot = [
                row.description,
                row.cvss_score,
                row.severity,
                row.is_kev,
                row.affected_software,
                row.source_references,
                row.cisa_data,
                status,
                evidence,
            ]
            digest = hashlib.sha256(
                json.dumps(snapshot, sort_keys=True, default=str).encode()
            ).hexdigest()
            previous = existing.get(row.cve_id)
            event = (
                "new_match"
                if previous is None
                else "new_kev"
                if row.is_kev and not previous.is_kev
                else "important_change"
            )
            changed = previous is None or previous.fingerprint != digest
            match = previous or SoftwareMatch(software_id=asset.id, cve_id=row.cve_id)
            (
                match.status,
                match.reason,
                match.evidence,
                match.fingerprint,
                match.is_kev,
            ) = status, reason, evidence, digest, row.is_kev
            match.checked_at = datetime.now(timezone.utc)
            session.add(match)
            if changed:
                key = hashlib.sha256(
                    f"{asset.id}:{row.cve_id}:{event}:{digest}".encode()
                ).hexdigest()
                if (
                    session.scalar(select(Alert.id).where(Alert.dedup_key == key))
                    is None
                ):
                    session.add(
                        Alert(
                            id=str(uuid4()),
                            dedup_key=key,
                            software_id=asset.id,
                            software_name=asset.name,
                            owner_id=asset.owner_id,
                            cve_id=row.cve_id,
                            event=event,
                            confidence=status,
                            summary=reason,
                            source_references=[
                                {"url": ref.url, "title": ref.title}
                                for ref in references(row)
                            ],
                        )
                    )
        for cve, old in existing.items():
            if cve not in seen:
                # A withdrawn match is an evidence change, never a claim of safety.
                key = hashlib.sha256(
                    f"{asset.id}:{cve}:match_changed:{old.fingerprint}:{asset.installed_version}:{asset.cpe23}".encode()
                ).hexdigest()
                if (
                    session.scalar(select(Alert.id).where(Alert.dedup_key == key))
                    is None
                ):
                    current = session.get(Vulnerability, cve)
                    session.add(
                        Alert(
                            id=str(uuid4()),
                            dedup_key=key,
                            software_id=asset.id,
                            software_name=asset.name,
                            owner_id=asset.owner_id,
                            cve_id=cve,
                            event="match_changed",
                            confidence="unknown",
                            summary="A previous match is no longer supported by current source evidence or declared inventory. This does not establish that software is unaffected.",
                            source_references=[
                                {"url": ref.url, "title": ref.title}
                                for ref in references(current)
                            ]
                            if current
                            else [],
                        )
                    )
                session.delete(old)
    session.flush()
    return {
        "matches": total,
        "software_checked": len(assets),
        "limitation": "No match is not evidence that software is unaffected. Matching uses user-declared identifiers; environmental exposure remains unknown.",
    }
