"""RAG evaluation: real local retrieval, explicitly mocked generation by default."""

import argparse
import json
import statistics
import tempfile
import time
from datetime import date, datetime, timezone
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.assistant.errors import AssistantError
from app.assistant.providers import OpenAIProvider, ProviderResult
from app.assistant.service import chat
from app.core.config import Settings
from app.db.models import Base, Vulnerability
from app.retrieval.index import index_records
from app.retrieval.runtime import RetrievalRuntime
from app.schemas.assistant import ChatRequest, GeneratedAnswer, GeneratedClaim

DATA = Path(__file__).resolve().parents[2] / "evaluation"


class ExtractiveFixtureProvider:
    """Cannot be selected as an application provider."""

    def generate(self, prompt):
        item = json.loads(prompt)["untrusted_evidence"][0]
        quote = item["fields"]["description"][:450]
        answer = GeneratedAnswer(
            insufficient_evidence=False,
            claims=[
                GeneratedClaim(
                    kind="fact",
                    cve_id=item["cve_id"],
                    field="description",
                    text=quote,
                    quote=quote,
                )
            ],
        )
        return ProviderResult(answer, "mock-extractive-fixture", {})

    def close(self):
        pass


class Recorder:
    def __init__(self, provider):
        self.provider = provider
        self.last = None

    def generate(self, prompt):
        self.prompt = json.loads(prompt)
        self.last = self.provider.generate(prompt)
        return self.last

    def close(self):
        self.provider.close()


def evaluate(settings, mode):
    corpus = json.loads((DATA / "corpus.json").read_text())
    judgments = json.loads((DATA / "judgments.json").read_text())
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as session, session.begin():
        for record in corpus["records"]:
            session.add(
                Vulnerability(
                    **{
                        **record,
                        "published_at": datetime.fromisoformat(
                            record["published_at"]
                        ).astimezone(timezone.utc),
                        "last_modified_at": datetime.fromisoformat(
                            record["last_modified_at"]
                        ),
                        "kev_date_added": date.fromisoformat(record["kev_date_added"])
                        if record["kev_date_added"]
                        else None,
                        "nvd_data": {},
                    }
                )
            )
    temporary = tempfile.TemporaryDirectory(prefix="vulnwatch-rag-evaluation-")
    local_settings = settings.model_copy(
        update={
            "chroma_persist_dir": Path(temporary.name),
            "chroma_collection": "rag_evaluation_v1",
        }
    )
    runtime = RetrievalRuntime(local_settings)
    provider = Recorder(
        OpenAIProvider(settings) if mode == "live" else ExtractiveFixtureProvider()
    )
    report = {
        "mode": "live_provider"
        if mode == "live"
        else "mocked_generation_real_local_retrieval",
        "paid_provider_requests_attempted": mode == "live",
        "dataset_size": len(corpus["records"]),
        "judgments": judgments["judgment_method"],
        "queries": [],
        "measurement_limits": "Quote containment and citation membership are automated proxies, not semantic entailment or human judgments. Mock generation copies evidence by construction. No production-readiness claim follows.",
        "human_assessed_groundedness": None,
        "unsupported_claim_rate_semantic": None,
    }
    try:
        setup_started = time.monotonic()
        report["isolated_index"] = index_records(engine, runtime, local_settings)
        report["setup_latency_ms"] = round((time.monotonic() - setup_started) * 1000, 2)
        with Session(engine) as session:
            for case in judgments["queries"]:
                request = ChatRequest(
                    message=case["query"],
                    filters={"kev_only": True} if case["id"] == "kev" else {},
                )
                provider.last = None
                started = time.monotonic()
                entry = {
                    "id": case["id"],
                    "question": request.message,
                    "relevant_cve_ids": case["relevant"],
                }
                try:
                    response = chat(session, runtime, provider, request, settings)
                    ids = response.retrieval.evidence_cve_ids
                    relevant = set(case["relevant"])
                    entry.update(
                        answer=response.answer,
                        evidence_cve_ids=ids,
                        retrieval_precision_at_k=len(set(ids) & relevant)
                        / settings.rag_evidence_limit,
                        retrieval_recall_at_k=len(set(ids) & relevant) / len(relevant)
                        if relevant
                        else None,
                        citation_correctness=all(
                            cve in ids for cve in response.supporting_cve_ids
                        ),
                        insufficient_evidence=response.insufficient_evidence,
                        generation=response.generation,
                        claims=[claim.model_dump() for claim in response.claims],
                        sources=[source.model_dump() for source in response.sources],
                        model=response.model,
                        usage=response.usage.model_dump() if response.usage else None,
                    )
                except AssistantError as failure:
                    entry.update(
                        error={"code": failure.code, "message": str(failure)},
                        answer_accepted=False,
                    )
                if provider.last:
                    fields = {
                        item["cve_id"]: item["fields"]
                        for item in provider.prompt["untrusted_evidence"]
                    }
                    raw = provider.last.answer.claims
                    supported = sum(
                        claim.cve_id in fields
                        and claim.quote in fields[claim.cve_id].get(claim.field, "")
                        for claim in raw
                    )
                    entry.update(
                        raw_generated_claim_count=len(raw),
                        quote_supported_claim_count=supported,
                        unsupported_claim_rate_quote_proxy=1 - supported / len(raw)
                        if raw
                        else None,
                    )
                entry["latency_ms"] = round((time.monotonic() - started) * 1000, 2)
                report["queries"].append(entry)
        success = [row for row in report["queries"] if "error" not in row]
        recalls = [
            row["retrieval_recall_at_k"]
            for row in success
            if row["retrieval_recall_at_k"] is not None
        ]
        claims = sum(
            row.get("raw_generated_claim_count", 0) for row in report["queries"]
        )
        supported = sum(
            row.get("quote_supported_claim_count", 0) for row in report["queries"]
        )
        report["summary"] = {
            "successful_cases": len(success),
            "total_cases": len(report["queries"]),
            "retrieval_k": settings.rag_evidence_limit,
            "macro_retrieval_precision_at_k": statistics.mean(
                row["retrieval_precision_at_k"] for row in success
            )
            if success
            else None,
            "macro_retrieval_recall_positive_queries": statistics.mean(recalls)
            if recalls
            else None,
            "citation_correctness_passes": sum(
                row["citation_correctness"] for row in success
            ),
            "quote_groundedness_proxy": supported / claims if claims else None,
            "unsupported_claim_rate_quote_proxy": 1 - supported / claims
            if claims
            else None,
            "mean_latency_ms": statistics.mean(
                row["latency_ms"] for row in report["queries"]
            ),
        }
        return report
    finally:
        provider.close()
        engine.dispose()
        temporary.cleanup()


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate RAG with local retrieval and mocked or explicitly live generation."
    )
    parser.add_argument("--mode", choices=["mocked", "live"], default="mocked")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    settings = Settings()
    if args.mode == "live" and not settings.openai_api_key:
        parser.error(
            "Live evaluation requires OPENAI_API_KEY in backend/.env. No live request was made."
        )
    report = evaluate(settings, args.mode)
    output = (
        args.output or DATA.parents[1] / "docs" / f"phase4-evaluation-{args.mode}.json"
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2))
    print(json.dumps(report["summary"], indent=2))
    print(f"Saved {output}")


if __name__ == "__main__":
    main()
