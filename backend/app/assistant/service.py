import re
import time

from app.assistant.prompts import build_prompt
from app.assistant.retrieval import retrieve
from app.assistant.validation import references, render_answer, validate_answer
from app.schemas.assistant import ChatResponse, TokenUsage


def chat(session, runtime, provider, request, settings):
    started = time.monotonic()
    evidence, metadata = retrieve(session, runtime, request, settings)
    missing_action = bool(
        re.search(
            r"\b(patch|remediation|remediate|upgrade|mitigation|workaround)\b",
            request.message,
            re.I,
        )
    ) and not any(item.fields["required_action"] for item in evidence)
    if evidence and missing_action:
        metadata.warnings.append(
            "Selected evidence has no explicit remediation action; linked advisory contents have not been fetched."
        )
    if not evidence or missing_action:
        return ChatResponse(
            answer=render_answer([], True),
            claims=[],
            supporting_cve_ids=[],
            sources=[],
            retrieval=metadata,
            model=None,
            usage=None,
            insufficient_evidence=True,
            generation="not_requested",
            latency_ms=round((time.monotonic() - started) * 1000, 2),
        )
    user_prompt, evidence, approximate_tokens = build_prompt(
        request, evidence, settings
    )
    metadata.evidence_cve_ids = [item.row.cve_id for item in evidence]
    metadata.evidence_count = len(evidence)
    result = provider.generate(user_prompt)
    claims = validate_answer(result.answer, evidence)
    supporting = list(dict.fromkeys(claim.cve_id for claim in claims))
    sources = [
        source
        for item in evidence
        if item.row.cve_id in supporting
        for source in references(item.row)
    ]
    return ChatResponse(
        answer=render_answer(claims, result.answer.insufficient_evidence),
        claims=claims,
        supporting_cve_ids=supporting,
        sources=sources,
        retrieval=metadata,
        model=result.model,
        usage=TokenUsage(**result.usage, approximate_input_tokens=approximate_tokens),
        insufficient_evidence=result.answer.insufficient_evidence,
        generation="llm",
        latency_ms=round((time.monotonic() - started) * 1000, 2),
    )
