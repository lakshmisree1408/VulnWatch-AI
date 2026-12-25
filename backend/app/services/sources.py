"""Official source clients with pacing, timeouts, bounded responses and retries."""

import logging
import time
from datetime import datetime
from email.utils import parsedate_to_datetime
from typing import Any

import httpx2 as httpx

from app.core.config import Settings
from app.services.normalize import SourceError, normalize_nvd, parse_kev

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
logger = logging.getLogger(__name__)


class Sources:
    def __init__(
        self, settings: Settings, client=None, sleep=time.sleep, clock=time.monotonic
    ):
        self.settings = settings
        self.client = client or httpx.Client(
            timeout=settings.source_timeout_seconds,
            headers={"User-Agent": "VulnWatchAI/0.2 (advisory monitor)"},
        )
        self.sleep, self.clock = sleep, clock
        self.last_nvd_request: float | None = None

    def close(self):
        self.client.close()

    def _json(self, url: str, params=None) -> Any:
        nvd = url == NVD_URL
        headers = {}
        if nvd and self.settings.nvd_api_key:
            headers["apiKey"] = self.settings.nvd_api_key.get_secret_value()
        pace = 0.65 if self.settings.nvd_api_key else 6.1
        for attempt in range(self.settings.source_max_attempts):
            if nvd and self.last_nvd_request is not None:
                self.sleep(max(0, pace - (self.clock() - self.last_nvd_request)))
            if nvd:
                self.last_nvd_request = self.clock()
            delay = min(2**attempt, 30)
            try:
                # Stream and bound body size to protect memory if upstream misbehaves.
                with self.client.stream(
                    "GET", url, params=params, headers=headers
                ) as response:
                    if (
                        response.status_code in (403, 429)
                        or response.status_code >= 500
                    ):
                        retry_after = response.headers.get("Retry-After", "")
                        if retry_after:
                            try:
                                delay = max(delay, float(retry_after))
                            except ValueError:
                                try:
                                    delay = max(
                                        delay,
                                        parsedate_to_datetime(retry_after).timestamp()
                                        - time.time(),
                                    )
                                except (ValueError, TypeError):
                                    pass
                        # Do not violate a long Retry-After by retrying early.
                        if delay > 60:
                            raise SourceError(
                                "Source requested a long retry delay; rerun synchronization later."
                            )
                        raise httpx.HTTPStatusError(
                            "Transient source error",
                            request=response.request,
                            response=response,
                        )
                    response.raise_for_status()
                    body = bytearray()
                    for chunk in response.iter_bytes():
                        body.extend(chunk)
                        if len(body) > 25 * 1024 * 1024:
                            raise SourceError(
                                "Source response exceeded the 25 MiB safety limit."
                            )
                    import json

                    return json.loads(body)
            except httpx.HTTPStatusError as exc:
                if (
                    exc.response.status_code not in (403, 429)
                    and exc.response.status_code < 500
                ):
                    raise SourceError(
                        f"Source returned HTTP {exc.response.status_code}."
                    ) from None
            except httpx.TransportError:
                pass
            except (ValueError, TypeError):
                raise SourceError("Source returned malformed JSON.") from None
            if attempt + 1 < self.settings.source_max_attempts:
                logger.warning(
                    "Source request failed; retry %s/%s",
                    attempt + 1,
                    self.settings.source_max_attempts,
                )
                self.sleep(delay)
        raise SourceError(
            "Source unavailable after bounded retries; no successful checkpoint recorded."
        )

    def nvd(self, start: datetime, end: datetime) -> list[dict]:
        rows, offset, total = [], 0, None
        seen = set()
        for _ in range(self.settings.sync_max_pages):
            payload = self._json(
                NVD_URL,
                {
                    "lastModStartDate": start.isoformat(timespec="milliseconds"),
                    "lastModEndDate": end.isoformat(timespec="milliseconds"),
                    "resultsPerPage": self.settings.nvd_page_size,
                    "startIndex": offset,
                },
            )
            try:
                entries = payload["vulnerabilities"]
                count = payload["totalResults"]
                if (
                    not isinstance(entries, list)
                    or type(count) is not int
                    or count < 0
                    or payload["startIndex"] != offset
                    or len(entries) > self.settings.nvd_page_size
                    or (total is not None and count != total)
                ):
                    raise ValueError("Inconsistent pagination")
                total = count
                if total > min(
                    self.settings.nvd_max_records,
                    self.settings.sync_max_pages * self.settings.nvd_page_size,
                ):
                    raise SourceError(
                        "NVD page/record safety cap reached. Use --hours for a smaller window or raise the configured caps; checkpoint unchanged."
                    )
                if offset + len(entries) > total or (not entries and offset < total):
                    raise ValueError("Incomplete page")
                page = [normalize_nvd(entry["cve"]) for entry in entries]
                for record in page:
                    if record["cve_id"] in seen:
                        raise ValueError("Repeated CVE across NVD pages")
                    seen.add(record["cve_id"])
                rows.extend(page)
                offset += len(entries)
                if offset >= total:
                    return rows
            except (KeyError, TypeError, ValueError) as exc:
                raise SourceError(
                    "Malformed or changing NVD pagination; retry the window."
                ) from exc
        raise SourceError(
            "NVD page safety cap reached. Use --hours for a smaller window or increase SYNC_MAX_PAGES; checkpoint unchanged."
        )

    def kev(self):
        payload = self._json(CISA_URL)
        return parse_kev(payload), {
            "catalogVersion": payload["catalogVersion"],
            "dateReleased": payload["dateReleased"],
            "count": payload["count"],
        }
