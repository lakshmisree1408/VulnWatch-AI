"""Fail-closed citation/quote validation; this is not a general entailment oracle."""

import re
from urllib.parse import urlsplit

from app.assistant.errors import AssistantError
from app.assistant.retrieval import CVE_RE, INJECTION
from app.schemas.assistant import GeneratedAnswer, SourceReference


def references(row):
    candidates = [(f"https://nvd.nist.gov/vuln/detail/{row.cve_id}", "NVD CVE record")]
    if row.is_kev:
        candidates.append(
            (
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                "CISA KEV catalog",
            )
        )
    for value in row.source_references or []:
        if isinstance(value, dict) and isinstance(value.get("url"), str):
            candidates.append((value["url"], "Advisory reference"))
    result, seen = [], set()
    for url, title in candidates:
        try:
            parsed = urlsplit(url)
            if (
                parsed.scheme not in ("https", "http")
                or not parsed.hostname
                or parsed.username
                or parsed.password
                or len(url) > 1500
            ):
                continue
        except ValueError:
            continue
        if url not in seen:
            seen.add(url)
            result.append(SourceReference(cve_id=row.cve_id, title=title, url=url))
        if len(result) == 6:
            break
    return result


def validate_answer(generated: GeneratedAnswer, evidence):
    selected = {item.row.cve_id: item for item in evidence}
    if generated.insufficient_evidence:
        if generated.claims:
            raise AssistantError(
                "ungrounded_answer",
                "Generated answer mixed insufficient evidence with factual claims; nothing was accepted.",
                502,
            )
        return []
    if not generated.claims:
        raise AssistantError(
            "ungrounded_answer", "Provider supplied no evidence-backed claims.", 502
        )
    claims = []
    for claim in generated.claims:
        item = selected.get(claim.cve_id)
        if (
            item is None
            or claim.quote not in item.fields.get(claim.field, "")
            or not claim.quote.strip()
        ):
            raise AssistantError(
                "ungrounded_answer",
                "Generated citation or supporting quote did not match the selected evidence.",
                502,
            )
        text = claim.text
        if INJECTION.search(text) or re.search(
            r"https?://|www\.|<[^>]+>|\]\(", text, re.I
        ):
            raise AssistantError(
                "ungrounded_answer",
                "Generated answer contained unsupported instructions or links.",
                502,
            )
        if any(cve.upper() != claim.cve_id for cve in CVE_RE.findall(text)):
            raise AssistantError(
                "ungrounded_answer",
                "Generated answer referenced an unsupported CVE.",
                502,
            )
        # A valid quote does not justify inventing a new score, date or product version.
        numbers = re.findall(r"\b\d+(?:\.\d+)*\b", CVE_RE.sub("", text))
        quote_numbers = set(
            re.findall(r"\b\d+(?:\.\d+)*\b", CVE_RE.sub("", claim.quote))
        )
        if any(number not in quote_numbers for number in numbers):
            raise AssistantError(
                "ungrounded_answer",
                "Generated score, version or date was not present in its supporting quote.",
                502,
            )
        if claim.kind == "remediation" and (
            claim.field != "required_action" or not item.fields["required_action"]
        ):
            raise AssistantError(
                "ungrounded_answer",
                "Remediation was not supported by an explicit advisory action.",
                502,
            )
        if (
            re.search(
                r"\b(you should|you must|recommend|patched in|fixed in|upgrade to|apply the patch)\b",
                text,
                re.I,
            )
            and claim.kind != "remediation"
        ):
            raise AssistantError(
                "ungrounded_answer",
                "Generated remediation lacked an advisory-supported action.",
                502,
            )
        if re.search(r"never exploited|not exploited|no exploitation", text, re.I):
            raise AssistantError(
                "ungrounded_answer",
                "Absence of exploitation cannot be established from this evidence.",
                502,
            )
        if (
            re.search(
                r"(known|actively|currently).{0,15}exploit|exploited in the wild|\bKEV\b|\bCISA\b",
                text,
                re.I,
            )
            and claim.field != "kev"
        ):
            raise AssistantError(
                "ungrounded_answer",
                "Exploitation claims must use authoritative KEV metadata.",
                502,
            )
        # Status, severity and advisory actions are deterministic, not model-inferred.
        if claim.field in ("kev", "cvss", "required_action"):
            claim = claim.model_copy(
                update={
                    "text": item.fields[claim.field],
                    "kind": "remediation"
                    if claim.field == "required_action"
                    else "fact",
                }
            )
        claims.append(claim)
    return claims


def render_answer(claims, insufficient: bool):
    if insufficient:
        return "The available stored advisories provide insufficient evidence to answer this question. Try a specific CVE ID or a narrower security topic. This dataset is a limited local subset, not the complete NVD or CISA catalog."
    labels = {
        "fact": "Published fact",
        "analysis": "Analysis (interpretation)",
        "remediation": "Advisory-supported action",
    }
    answer = "\n\n".join(
        f"{labels[claim.kind]} · {claim.cve_id}\n{claim.text}" for claim in claims
    )
    if not any(claim.kind == "remediation" for claim in claims):
        answer += "\n\nNo verified remediation instructions are supplied in this answer; linked advisory contents have not been fetched."
    return answer
