"""Validate upstream identity and preserve fields not projected into the query schema."""

import re
from datetime import date, datetime, timezone
from typing import Any

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,19}$")


class SourceError(Exception):
    """Safe, non-secret error suitable for sync logs."""


def timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return (
        parsed.replace(tzinfo=timezone.utc)
        if parsed.tzinfo is None
        else parsed.astimezone(timezone.utc)
    )


def normalize_nvd(cve: dict[str, Any]) -> dict[str, Any]:
    try:
        cve_id = cve["id"]
        if not isinstance(cve_id, str) or not CVE_PATTERN.fullmatch(cve_id):
            raise ValueError("Invalid CVE identifier")
        descriptions = cve["descriptions"]
        description = next(
            (entry["value"] for entry in descriptions if entry.get("lang") == "en"),
            descriptions[0]["value"]
            if descriptions
            else "No description supplied by NVD.",
        )
        if not isinstance(description, str):
            raise ValueError("Invalid description")
        score, severity = None, None
        metrics = cve.get("metrics", {})
        # Prefer v4, then v3.1, v3.0, v2; prefer the primary assessment within each version.
        for version in (
            "cvssMetricV40",
            "cvssMetricV31",
            "cvssMetricV30",
            "cvssMetricV2",
        ):
            candidates = metrics.get(version, [])
            if not candidates:
                continue
            metric = next(
                (m for m in candidates if m.get("type") == "Primary"), candidates[0]
            )
            data = metric["cvssData"]
            score = data.get("baseScore")
            if score is not None and (
                isinstance(score, bool)
                or not isinstance(score, (int, float))
                or not 0 <= score <= 10
            ):
                raise ValueError("Invalid CVSS score")
            severity = data.get("baseSeverity", metric.get("baseSeverity"))
            if severity is not None:
                severity = severity.upper()
                if severity not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"}:
                    severity = None
            break
        configurations, references = (
            cve.get("configurations", []),
            cve.get("references", []),
        )
        if not isinstance(configurations, list) or not isinstance(references, list):
            raise ValueError("Invalid structured source fields")
        return dict(
            cve_id=cve_id,
            description=description,
            published_at=timestamp(cve["published"]),
            last_modified_at=timestamp(cve["lastModified"]),
            cvss_score=score,
            severity=severity,
            affected_software=configurations,
            source_references=references,
            nvd_data=cve,
        )
    except (KeyError, TypeError, ValueError, AttributeError, IndexError) as exc:
        raise SourceError(
            "Malformed NVD CVE record; window was not committed."
        ) from exc


def parse_kev(payload: Any) -> dict[str, dict[str, Any]]:
    try:
        entries = payload["vulnerabilities"]
        # A partial/empty response must never clear exploitation flags.
        if (
            not isinstance(entries, list)
            or not entries
            or payload["count"] != len(entries)
        ):
            raise ValueError("Incomplete catalog")
        if not isinstance(payload["catalogVersion"], str):
            raise ValueError("Missing catalog version")
        timestamp(payload["dateReleased"])
        result = {}
        for entry in entries:
            cve_id = entry["cveID"]
            if (
                not isinstance(cve_id, str)
                or not CVE_PATTERN.fullmatch(cve_id)
                or cve_id in result
            ):
                raise ValueError("Invalid or duplicate CVE identity")
            date.fromisoformat(entry["dateAdded"])
            for field in (
                "shortDescription",
                "vendorProject",
                "product",
                "requiredAction",
            ):
                if not isinstance(entry[field], str):
                    raise ValueError("Malformed catalog entry")
            result[cve_id] = entry
        return result
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise SourceError(
            "Malformed or incomplete CISA KEV catalog; previous data retained."
        ) from exc
