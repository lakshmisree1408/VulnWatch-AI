"""Explainable local triage rules. Never infer organizational exposure or execute actions."""

import re

from app.assistant.retrieval import INJECTION
from app.schemas.agents import RemediationFinding, RiskFinding

PRIORITY_ORDER = {"P1": 0, "P2": 1, "NEEDS_REVIEW": 2, "P3": 3, "P4": 4}
IMPACTS = {
    "sql injection": "SQL query manipulation",
    "arbitrary commands": "Command execution",
    "command injection": "Command execution",
    "remote execution": "Remote execution",
    "remote code execution": "Remote code execution",
    "arbitrary code": "Code execution",
    "denial of service": "Availability loss",
    "account takeover": "Account takeover",
    "cross-site scripting": "Browser script execution",
    "privilege escalation": "Privilege escalation",
    "escalate to root": "Elevated local privileges",
    "authentication bypass": "Authentication bypass",
    "out-of-bounds read": "Out-of-bounds memory read",
}


def classify_risk(record):
    available = {
        "description": bool(record.description.strip()),
        "cvss": record.cvss_score is not None,
        "severity": record.severity is not None,
        "products": bool(record.affected_software),
        "references": bool(record.references),
    }
    count = sum(available.values())
    completeness = "complete" if count == 5 else "partial" if count >= 3 else "limited"
    if record.is_kev:
        priority = "P1"
        reason = "Cached CISA KEV membership requires prompt applicability review, regardless of CVSS."
    elif record.severity in ("CRITICAL", "HIGH"):
        priority = "P2"
        reason = "Published critical/high severity warrants prioritized applicability review."
    elif record.severity is None:
        priority = "NEEDS_REVIEW"
        reason = "Published severity is unavailable; missing data is not low risk."
    elif record.severity == "MEDIUM":
        priority = "P3"
        reason = "Published medium severity warrants planned review; environmental exposure remains unknown."
    else:
        priority = "P4"
        reason = "Published low/none severity supports routine review, not a claim of safety."
    effects = list(
        dict.fromkeys(
            label
            for term, label in IMPACTS.items()
            if term in record.description.lower()
        )
    )
    impact = (
        "Potential effects stated in the description: " + ", ".join(effects) + "."
        if effects
        else "Potential impact is not classified by these deterministic rules; review the source description."
    )
    snippets = [
        sentence.strip()[:600]
        for sentence in re.split(r"(?<=[.!?])\s+", record.description)
        if any(term in sentence.lower() for term in IMPACTS)
    ][:3]
    limitations = [
        *record.limitations,
        "No organizational deployment, reachability, configuration or compensating-control evidence was provided.",
    ]
    if record.cvss_score is not None and record.severity is not None:
        score=record.cvss_score
        compatible={"NONE":score==0,"LOW":0<score<4,"MEDIUM":4<=score<7,"HIGH":7<=score<=10,"CRITICAL":9<=score<=10}
        if not compatible[record.severity]:
            limitations.append("Published score/severity metadata conflict; verify the original metric version/source. Neither value was corrected or treated as environmental exposure.")
    if not available["products"]:
        limitations.append(
            "Structured affected-product information is unavailable; applicability cannot be established."
        )
    if record.cvss_score is None:
        limitations.append("CVSS score is missing; it was not replaced with zero.")
    return RiskFinding(
        cve_id=record.cve_id,
        published_severity=record.severity,
        cvss_score=record.cvss_score,
        known_exploitation="Listed in the cached CISA KEV catalog."
        if record.is_kev
        else "Not listed in cached KEV; exploitation elsewhere is not ruled out.",
        potential_impact=impact,
        explanation=[
            reason,
            f"Evidence completeness: {completeness} ({count}/5 documented dimensions).",
            "Product metadata supports applicability review only; it does not establish this organization is affected.",
            "Custom priority is an ordinal triage rule, not an official CVSS metric or exploitation probability.",
        ],
        limitations=limitations,
        priority=priority,
        evidence_completeness=completeness,
        impact_evidence=snippets,
        evidence_dimensions=available,
    )


def remediation_intelligence(record):
    action = record.required_action
    limitations = [
        *record.limitations,
        "Reference URLs alone do not establish a fix. Linked pages were not fetched. No action was executed.",
    ]
    if action and INJECTION.search(action):
        action = None
        limitations.append(
            "Instruction-like advisory text was excluded from verified guidance."
        )
    fixed = []
    if action and not re.search(
        r"\b(?:not|never|no)\b.{0,48}\b(?:fixed|patched|fix|patch|upgrade|update)\b|do not (?:upgrade|update)|still vulnerable", action, re.I
    ):
        fixed = list(
            dict.fromkeys(
                re.findall(
                    r"\b(?:fixed in|patched in|upgrade to|update to)\s+(?:version\s+)?(\d+(?:\.[0-9a-z_-]+)+)",
                    action,
                    re.I,
                )
            )
        )
    if not action:
        limitations.append(
            "No explicit remediation action is present in the stored trusted evidence; no fixed version is inferred."
        )
    return RemediationFinding(
        cve_id=record.cve_id,
        status="documented" if action else "unavailable",
        guidance=action,
        guidance_source="CISA KEV requiredAction" if action else None,
        references=record.references,
        limitations=limitations,
        fixed_versions=fixed,
        verification="Exact stored advisory action; not independently tested."
        if action
        else "Unavailable",
    )
