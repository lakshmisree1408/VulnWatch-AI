"""Reproducible isolated retrieval evaluation. Never writes evaluation rows to PostgreSQL."""

import argparse
import hashlib
import json
import tempfile
from datetime import date, datetime
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.api.vulnerabilities import query_page
from app.core.config import Settings
from app.db.models import Base, Vulnerability
from app.retrieval.index import index_records
from app.retrieval.runtime import RetrievalRuntime
from app.retrieval.search import semantic_search

DATA = Path(__file__).resolve().parents[2] / "evaluation"


def metrics(retrieved: list[str], relevant: list[str], k: int) -> dict:
    matches = len(set(retrieved[:k]) & set(relevant))
    return {
        "precision_at_k": matches / k,
        "recall_at_k": matches / len(relevant) if relevant else None,
        "hits": matches,
        "retrieved": retrieved[:k],
        "relevant_count": len(relevant),
    }


def evaluate(settings: Settings, k: int) -> dict:
    corpus_bytes = (DATA / "corpus.json").read_bytes()
    corpus = json.loads(corpus_bytes)
    judgments = json.loads((DATA / "judgments.json").read_text())
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as session, session.begin():
        for record in corpus["records"]:
            values = {
                **record,
                "published_at": datetime.fromisoformat(record["published_at"]),
                "last_modified_at": datetime.fromisoformat(record["last_modified_at"]),
                "kev_date_added": date.fromisoformat(record["kev_date_added"])
                if record["kev_date_added"]
                else None,
                "nvd_data": {},
            }
            session.add(Vulnerability(**values))
    report = {
        "dataset_size": len(corpus["records"]),
        "corpus_sha256": hashlib.sha256(corpus_bytes).hexdigest(),
        "judgment_method": judgments["judgment_method"],
        "k": k,
        "model": settings.embedding_model,
        "revision": settings.embedding_revision,
        "queries": [],
        "method": "Semantic natural-language query vs existing substring keyword search using both the same query and a disclosed curated literal query; keyword tie-break by publication descending/CVE ID. P@K always divides by K, including when fewer results return. R@K is null when no judged relevant documents exist.",
    }
    try:
        with tempfile.TemporaryDirectory(prefix="vulnwatch-evaluation-") as directory:
            local = settings.model_copy(
                update={
                    "chroma_persist_dir": Path(directory),
                    "chroma_collection": "evaluation_v1",
                }
            )
            runtime = RetrievalRuntime(local)
            report["index"] = index_records(engine, runtime, local)
            with Session(engine) as session:
                for query in judgments["queries"]:
                    semantic = semantic_search(session, runtime, query["query"], k)
                    same_query = query_page(
                        session, 1, k, query["query"], None, None, "published_desc"
                    )
                    curated = query_page(
                        session, 1, k, query["keyword"], None, None, "published_desc"
                    )
                    report["queries"].append(
                        {
                            **query,
                            "semantic": metrics(
                                [row.cve_id for row in semantic.items],
                                query["relevant"],
                                k,
                            ),
                            "keyword_same_query": metrics(
                                [row.cve_id for row in same_query.items],
                                query["relevant"],
                                k,
                            ),
                            "keyword_curated_literal": metrics(
                                [row.cve_id for row in curated.items],
                                query["relevant"],
                                k,
                            ),
                        }
                    )
        report["macro_average"] = {}
        for method in ("semantic", "keyword_same_query", "keyword_curated_literal"):
            values = [query[method] for query in report["queries"]]
            recalls = [
                value["recall_at_k"]
                for value in values
                if value["recall_at_k"] is not None
            ]
            report["macro_average"][method] = {
                "precision_at_k": sum(v["precision_at_k"] for v in values)
                / len(values),
                "recall_at_k_positive_queries": sum(recalls) / len(recalls)
                if recalls
                else None,
            }
        return report
    finally:
        engine.dispose()


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate isolated MiniLM retrieval against the checked-in NVD snapshot."
    )
    parser.add_argument("--k", type=int, default=5)
    parser.add_argument(
        "--output",
        type=Path,
        default=DATA.parents[1] / "docs" / "phase3-evaluation.json",
    )
    args = parser.parse_args()
    if not 1 <= args.k <= 50:
        parser.error("--k must be 1–50")
    report = evaluate(Settings(), args.k)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2))
    print(json.dumps(report["macro_average"], indent=2))
    print(f"Saved evaluation: {args.output}")


if __name__ == "__main__":
    main()
