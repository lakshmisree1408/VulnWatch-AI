import json
from datetime import datetime, timezone
from pathlib import Path

from app.agents.intelligence import classify_risk, remediation_intelligence
from app.schemas.agents import EvidenceRecord


def evaluate():
    corpus = json.loads(
        (
            Path(__file__).resolve().parents[2] / "evaluation/agent_cases.json"
        ).read_text()
    )
    results = []
    for index, case in enumerate(corpus["cases"], 1):
        row = EvidenceRecord(
            cve_id=f"CVE-2099-{index:04}",
            description="Synthetic fixture: SQL injection may cause data access.",
            published_at=datetime(2099, 1, 1, tzinfo=timezone.utc),
            severity=case["severity"],
            cvss_score=case["cvss_score"],
            is_kev=case["is_kev"],
            affected_software=[{"fixture": True}] if case["products"] else [],
            references=[],
            required_action=case.get("action"),
        )
        risk = classify_risk(row)
        remediation = remediation_intelligence(row)
        passed = (
            risk.priority == case["expected_priority"]
            and remediation.fixed_versions == case.get("expected_fixed", [])
            and remediation.guidance == case.get("action")
            and "Unknown" in risk.exposure
        )
        results.append(
            {
                "case": case["name"],
                "passed": passed,
                "risk": risk.model_dump(),
                "remediation": remediation.model_dump(),
            }
        )
    return {
        "provenance": corpus["provenance"],
        "llm_used": False,
        "passed": sum(row["passed"] for row in results),
        "total": len(results),
        "cases": results,
    }


if __name__ == "__main__":
    report = evaluate()
    output = Path(__file__).resolve().parents[3] / "docs/phase5b-evaluation.json"
    output.write_text(json.dumps(report, indent=2))
    print(f"{report['passed']}/{report['total']} fixture cases passed")
    raise SystemExit(0 if report["passed"] == report["total"] else 1)
