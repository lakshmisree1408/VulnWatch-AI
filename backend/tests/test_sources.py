from copy import deepcopy
from datetime import datetime, timezone

import httpx2 as httpx
import pytest

from app.core.config import Settings
from app.services.normalize import SourceError, normalize_nvd, parse_kev
from app.services.sources import Sources


def test_normalization_preserves_payload_and_missing_fields(nvd_record):
    normalized = normalize_nvd(nvd_record)
    assert normalized["cvss_score"] == 9.8
    assert normalized["severity"] == "CRITICAL"
    assert normalized["nvd_data"] == nvd_record
    assert normalized["affected_software"] == nvd_record["configurations"]
    assert normalized["source_references"] == nvd_record["references"]
    assert normalized["published_at"].tzinfo == timezone.utc
    nvd_record.pop("metrics")
    nvd_record.pop("configurations")
    normalized = normalize_nvd(nvd_record)
    assert normalized["cvss_score"] is None
    assert normalized["severity"] is None
    assert normalized["affected_software"] == []


def test_cvss_primary_and_version_precedence(nvd_record):
    nvd_record["metrics"]["cvssMetricV31"].insert(
        0, {"type": "Secondary", "cvssData": {"baseScore": 1.1, "baseSeverity": "LOW"}}
    )
    assert normalize_nvd(nvd_record)["cvss_score"] == 9.8
    nvd_record["metrics"]["cvssMetricV40"] = [
        {"type": "Primary", "cvssData": {"baseScore": 10, "baseSeverity": "CRITICAL"}}
    ]
    assert normalize_nvd(nvd_record)["cvss_score"] == 10


@pytest.mark.parametrize(
    "field,value", [("id", "invalid"), ("published", "invalid"), ("references", {})]
)
def test_malformed_nvd(nvd_record, field, value):
    nvd_record[field] = value
    with pytest.raises(SourceError):
        normalize_nvd(nvd_record)


def test_kev_parsing_and_metadata(kev_payload):
    parsed = parse_kev(kev_payload)
    assert parsed["CVE-2025-10001"]["requiredAction"] == "Test-only action"
    assert parsed["CVE-2025-10001"]["dueDate"] == "2025-01-25"


@pytest.mark.parametrize("change", ["count", "empty", "date", "duplicate", "missing"])
def test_malformed_kev_rejected(kev_payload, change):
    if change == "count":
        kev_payload["count"] = 9
    if change == "empty":
        kev_payload.update(count=0, vulnerabilities=[])
    if change == "date":
        kev_payload["vulnerabilities"][0]["dateAdded"] = "not-a-date"
    if change == "duplicate":
        kev_payload["vulnerabilities"] *= 2
        kev_payload["count"] = 2
    if change == "missing":
        kev_payload["vulnerabilities"][0].pop("requiredAction")
    with pytest.raises(SourceError):
        parse_kev(kev_payload)


def client(handler, **settings):
    waits = []
    source = Sources(
        Settings(_env_file=None, **settings),
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=waits.append,
        clock=lambda: 0,
    )
    return source, waits


def test_nvd_pagination_and_pacing(nvd_record):
    calls = []

    def handler(request):
        index = int(request.url.params["startIndex"])
        calls.append(index)
        record = deepcopy(nvd_record)
        record["id"] = f"CVE-2025-{10001 + index}"
        return httpx.Response(
            200,
            json={
                "startIndex": index,
                "totalResults": 2,
                "vulnerabilities": [{"cve": record}],
            },
        )

    source, waits = client(handler, nvd_page_size=1)
    rows = source.nvd(
        datetime(2025, 1, 1, tzinfo=timezone.utc),
        datetime(2025, 1, 2, tzinfo=timezone.utc),
    )
    assert len(rows) == 2
    assert calls == [0, 1]
    assert waits == [6.1]


@pytest.mark.parametrize("failure", ["timeout", "429", "503"])
def test_bounded_external_retries(failure):
    calls = []

    def handler(request):
        calls.append(request)
        if failure == "timeout":
            raise httpx.ReadTimeout("test timeout", request=request)
        return httpx.Response(int(failure), headers={"Retry-After": "2"})

    source, waits = client(handler, source_max_attempts=3)
    with pytest.raises(SourceError, match="bounded retries"):
        source.kev()
    assert len(calls) == 3
    assert len(waits) == 2
    assert all(delay <= 60 for delay in waits)


def test_retry_then_success(kev_payload):
    calls = []

    def handler(request):
        calls.append(request)
        return (
            httpx.Response(503)
            if len(calls) == 1
            else httpx.Response(200, json=kev_payload)
        )

    source, _ = client(handler)
    assert len(source.kev()[0]) == 1
    assert len(calls) == 2


def test_malformed_json_does_not_retry():
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, text="not json")

    source, _ = client(handler)
    with pytest.raises(SourceError, match="malformed JSON"):
        source.kev()
    assert len(calls) == 1


def test_page_cap_never_silently_truncates(nvd_record):
    source, _ = client(
        lambda request: httpx.Response(
            200,
            json={
                "startIndex": 0,
                "totalResults": 2,
                "vulnerabilities": [{"cve": nvd_record}],
            },
        ),
        sync_max_pages=1,
        nvd_page_size=1,
    )
    with pytest.raises(SourceError, match="safety cap"):
        source.nvd(
            datetime(2025, 1, 1, tzinfo=timezone.utc),
            datetime(2025, 1, 2, tzinfo=timezone.utc),
        )


def test_changed_pagination_rejected():
    source, _ = client(
        lambda request: httpx.Response(
            200, json={"startIndex": 5, "totalResults": 2, "vulnerabilities": []}
        )
    )
    with pytest.raises(SourceError, match="pagination"):
        source.nvd(
            datetime(2025, 1, 1, tzinfo=timezone.utc),
            datetime(2025, 1, 2, tzinfo=timezone.utc),
        )


def test_long_retry_after_stops_instead_of_retrying_early():
    source, waits = client(
        lambda request: httpx.Response(429, headers={"Retry-After": "3600"})
    )
    with pytest.raises(SourceError, match="long retry delay"):
        source.kev()
    assert not waits


def test_repeated_cve_across_pages_is_rejected(nvd_record):
    source, _ = client(
        lambda request: httpx.Response(
            200,
            json={
                "startIndex": int(request.url.params["startIndex"]),
                "totalResults": 2,
                "vulnerabilities": [{"cve": nvd_record}],
            },
        ),
        nvd_page_size=1,
    )
    with pytest.raises(SourceError, match="pagination"):
        source.nvd(
            datetime(2025, 1, 1, tzinfo=timezone.utc),
            datetime(2025, 1, 2, tzinfo=timezone.utc),
        )
