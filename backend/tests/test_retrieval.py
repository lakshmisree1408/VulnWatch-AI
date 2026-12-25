from copy import deepcopy
from datetime import datetime, timezone
from unittest.mock import Mock

import numpy as np
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.models import Vulnerability
from app.main import with_cors
from app.retrieval.documents import MAX_DOCUMENT_CHARS, prepare_document
from app.retrieval.embeddings import Embedder
from app.retrieval.errors import EmbeddingUnavailable, RetrievalError, VectorUnavailable
from app.retrieval.index import index_records, indexing_lock
from app.retrieval.runtime import RetrievalRuntime
from app.retrieval.search import semantic_search
from app.retrieval.vector_store import VectorStore, metadata_filter
from app.services.normalize import normalize_nvd
from app.services.repository import store_nvd
from tests.auth_helpers import create_feature_app as create_app


@pytest.fixture
def retrieval_settings(tmp_path):
    return Settings(
        _env_file=None,
        database_url=None,
        chroma_persist_dir=tmp_path / "vectors",
        embedding_cache_dir=tmp_path / "models",
        index_batch_size=1,
    )


@pytest.fixture
def row(nvd_record):
    return Vulnerability(**normalize_nvd(nvd_record), is_kev=False)


class FixedEmbedder:
    signature = "test-only-embedding-space"

    def __init__(self):
        self.calls = []

    def encode(self, texts):
        self.calls.extend(texts)
        return [[1.0, 0.0, 0.0] for _ in texts]


@pytest.fixture
def runtime(retrieval_settings):
    instance = RetrievalRuntime(retrieval_settings)
    instance.embedder = FixedEmbedder()
    instance.store = VectorStore(retrieval_settings, instance.embedder.signature)
    return instance


def add_record(engine, nvd_record, cve_id=None, severity=None, kev=False):
    payload = deepcopy(nvd_record)
    if cve_id:
        payload["id"] = cve_id
    with Session(engine) as session, session.begin():
        store_nvd(session, [normalize_nvd(payload)])
        row = session.get(Vulnerability, payload["id"])
        if severity is not None:
            row.severity = severity
        row.is_kev = kev


def test_document_deterministic_and_safe_missing_fields(row):
    first = prepare_document(row)
    assert first == prepare_document(row)
    assert first.id == row.cve_id
    assert "9.8" in first.text and "CRITICAL" in first.text
    assert "https://example.com/advisory" in first.text
    assert first.metadata["is_kev"] is False
    row.cvss_score = row.severity = None
    row.affected_software = []
    row.source_references = []
    document = prepare_document(row)
    assert "not supplied" in document.text
    assert document.metadata["severity"] == "UNKNOWN"
    assert "cvss_score" not in document.metadata
    assert document.content_hash != first.content_hash


def test_document_size_and_relevant_change_hash(row):
    row.description = "A" * 30000
    row.affected_software = [{"value": "B" * 20000}]
    row.source_references = [{"url": "https://example.com/" + "x" * 20000}]
    first = prepare_document(row)
    assert len(first.text) <= MAX_DOCUMENT_CHARS and "[truncated]" in first.text
    row.source_references[0]["url"] += "tail-change"
    assert prepare_document(row).content_hash != first.content_hash
    row.updated_at = datetime.now(timezone.utc)
    second = prepare_document(row)
    row.updated_at = datetime(2000, 1, 1, tzinfo=timezone.utc)
    assert prepare_document(row).content_hash == second.content_hash


def test_document_hash_ignores_json_key_order_and_timezone(row):
    before = prepare_document(row)
    row.source_references = [
        {"tags": ["Vendor Advisory"], "url": "https://example.com/advisory"}
    ]
    assert before.content_hash == prepare_document(row).content_hash


def test_model_loaded_once_cpu_chunking_and_normalized_output(retrieval_settings):
    tokenizer = Mock()
    tokenizer.encode.return_value = list(range(30))
    tokenizer.decode.side_effect = lambda ids, **kwargs: str(ids)
    model = Mock(max_seq_length=10, tokenizer=tokenizer)
    model.encode.side_effect = lambda texts, **kwargs: np.array(
        [[3.0, 4.0, 0.0] for _ in texts]
    )
    factory = Mock(return_value=model)
    embedder = Embedder(retrieval_settings, factory=factory)
    vectors = embedder.encode(["test long document", "test other document"])
    assert len(vectors) == 2 and np.linalg.norm(vectors[0]) == pytest.approx(1)
    assert len(model.encode.call_args.args[0]) == 8
    embedder.encode(["query"])
    assert factory.call_count == 1
    assert factory.call_args.kwargs["device"] == "cpu"
    assert factory.call_args.kwargs["trust_remote_code"] is False
    assert embedder.encode([]) == []


def test_model_initialization_failure_is_safe_and_cooled_down(retrieval_settings):
    factory = Mock(side_effect=RuntimeError("private token should not be exposed"))
    embedder = Embedder(retrieval_settings, factory=factory)
    with pytest.raises(EmbeddingUnavailable, match="initialization failed"):
        embedder.encode(["test"])
    with pytest.raises(EmbeddingUnavailable, match="retry in one minute"):
        embedder.encode(["test"])
    assert factory.call_count == 1


def test_embedding_output_failure(retrieval_settings):
    tokenizer = Mock()
    tokenizer.encode.return_value = [1]
    tokenizer.decode.return_value = "test"
    model = Mock(max_seq_length=256, tokenizer=tokenizer)
    model.encode.return_value = np.array([[float("nan"), 0.0, 0.0]])
    embedder = Embedder(retrieval_settings, factory=Mock(return_value=model))
    with pytest.raises(EmbeddingUnavailable, match="generation failed"):
        embedder.encode(["test"])


def test_chroma_upsert_persistence_and_deletion(runtime, row, retrieval_settings):
    document = prepare_document(row)
    runtime.store.upsert([document], [[1.0, 0.0, 0.0]])
    runtime.store.upsert([document], [[1.0, 0.0, 0.0]])
    assert runtime.store.count() == 1
    reopened = VectorStore(retrieval_settings, runtime.embedder.signature)
    assert reopened.count() == 1
    assert (
        reopened.existing([row.cve_id])[row.cve_id]["content_hash"]
        == document.content_hash
    )
    reopened.delete([row.cve_id])
    assert reopened.count() == 0


def test_embedding_space_mismatch_is_rejected(runtime, retrieval_settings):
    runtime.store.count()
    wrong = VectorStore(retrieval_settings, "different-model-signature")
    with pytest.raises(VectorUnavailable, match="different embedding"):
        wrong.count()


def test_indexing_idempotent_updates_and_deletion(
    db_engine, runtime, retrieval_settings, nvd_record
):
    add_record(db_engine, nvd_record)
    first = index_records(db_engine, runtime, retrieval_settings)
    second = index_records(db_engine, runtime, retrieval_settings)
    assert (
        first["upserted"] == 1 and second["upserted"] == 0 and second["unchanged"] == 1
    )
    assert len(runtime.embedder.calls) == 1
    with Session(db_engine) as session, session.begin():
        session.get(
            Vulnerability, nvd_record["id"]
        ).description = "Changed authoritative description"
    third = index_records(db_engine, runtime, retrieval_settings)
    assert third["upserted"] == 1 and len(runtime.embedder.calls) == 2
    with Session(db_engine) as session, session.begin():
        session.execute(delete(Vulnerability))
    fourth = index_records(db_engine, runtime, retrieval_settings)
    assert fourth["deleted"] == 1 and runtime.store.count() == 0


def test_partial_index_failure_retries_only_unfinished_batches(
    db_engine, runtime, retrieval_settings, nvd_record
):
    add_record(db_engine, nvd_record)
    add_record(db_engine, nvd_record, "CVE-2025-10002")
    original = runtime.embedder.encode
    runtime.embedder.encode = Mock(
        side_effect=[[[1.0, 0.0, 0.0]], EmbeddingUnavailable("test failure")]
    )
    with pytest.raises(RetrievalError, match="test failure"):
        index_records(db_engine, runtime, retrieval_settings)
    assert runtime.store.count() == 1
    runtime.embedder.encode = original
    result = index_records(db_engine, runtime, retrieval_settings)
    assert result["upserted"] == 1 and result["unchanged"] == 1
    assert runtime.store.count() == 2


def test_index_lock_prevents_overlap(db_engine, retrieval_settings):
    with indexing_lock(db_engine, retrieval_settings):
        with pytest.raises(RetrievalError, match="Another indexing"):
            with indexing_lock(db_engine, retrieval_settings):
                pass
    with indexing_lock(db_engine, retrieval_settings):
        pass


def test_filter_syntax_boolean_types():
    assert metadata_filter(None, None) is None
    assert metadata_filter("UNKNOWN", None) == {"severity": {"$eq": "UNKNOWN"}}
    assert metadata_filter(None, True) == {"is_kev": {"$eq": True}}
    assert metadata_filter("HIGH", False) == {
        "$and": [{"severity": {"$eq": "HIGH"}}, {"is_kev": {"$eq": False}}]
    }


def test_empty_collection_does_not_load_model(db_engine, runtime):
    runtime.embedder.encode = Mock(side_effect=AssertionError("must not initialize"))
    with Session(db_engine) as session:
        result = semantic_search(session, runtime, "remote code execution", 5)
    assert result.items == [] and result.indexed_count == 0
    runtime.embedder.encode.assert_not_called()


def test_semantic_filters_and_source_references(
    db_engine, runtime, retrieval_settings, nvd_record
):
    add_record(db_engine, nvd_record, severity="HIGH", kev=True)
    add_record(db_engine, nvd_record, "CVE-2025-10002", severity="LOW")
    index_records(db_engine, runtime, retrieval_settings)
    with Session(db_engine) as session:
        result = semantic_search(session, runtime, "exploit", 5, "HIGH", True)
    assert len(result.items) == 1 and result.items[0].cve_id == nvd_record["id"]
    assert result.items[0].distance == pytest.approx(0)
    assert result.items[0].cosine_similarity == pytest.approx(1)
    assert result.items[0].source_references == nvd_record["references"]
    with Session(db_engine) as session:
        assert not semantic_search(session, runtime, "exploit", 5, "LOW", True).items


def test_stale_and_deleted_records_are_never_returned(
    db_engine, runtime, retrieval_settings, nvd_record
):
    add_record(db_engine, nvd_record)
    index_records(db_engine, runtime, retrieval_settings)
    with Session(db_engine) as session, session.begin():
        session.get(
            Vulnerability, nvd_record["id"]
        ).description = "New description not yet indexed"
    with Session(db_engine) as session:
        assert not semantic_search(session, runtime, "test", 5).items
    with Session(db_engine) as session, session.begin():
        session.execute(delete(Vulnerability))
    with Session(db_engine) as session:
        result = semantic_search(session, runtime, "test", 5)
        assert not result.items and result.stale_candidates_skipped == 1


@pytest.fixture
def search_api(db_engine, runtime, retrieval_settings):
    api = create_app(retrieval_settings)
    api.state.db_engine, api.state.retrieval = db_engine, runtime
    with TestClient(with_cors(api)) as client:
        yield client


@pytest.mark.parametrize(
    "params",
    [
        {},
        {"q": ""},
        {"q": "   "},
        {"q": "a" * 1001},
        {"q": "test", "limit": 0},
        {"q": "test", "limit": 51},
        {"q": "test", "severity": "invalid"},
        {"q": "test", "kev_only": "invalid"},
    ],
)
def test_semantic_api_validation(search_api, params):
    response = search_api.get("/api/search/semantic", params=params)
    assert response.status_code == 422 and "error" in response.json()


def test_semantic_api_empty_response(search_api):
    response = search_api.get(
        "/api/search/semantic", params={"q": "authentication bypass"}
    )
    assert response.status_code == 200 and response.json()["items"] == []
    assert response.json()["distance_metric"] == "cosine_distance"


@pytest.mark.parametrize("failure", ["model", "vector"])
def test_semantic_api_failures_are_structured(
    search_api, runtime, db_engine, retrieval_settings, nvd_record, failure
):
    add_record(db_engine, nvd_record)
    index_records(db_engine, runtime, retrieval_settings)
    if failure == "model":
        runtime.embedder.encode = Mock(
            side_effect=EmbeddingUnavailable("Model unavailable")
        )
    else:
        runtime.store.query = Mock(side_effect=VectorUnavailable("Vector unavailable"))
    response = search_api.get(
        "/api/search/semantic", params={"q": "remote code execution"}
    )
    assert (
        response.status_code == 503 and response.json()["error"]["code"] == "http_error"
    )


def test_vector_failure_wrapped_without_private_details(runtime):
    runtime.store._collection = Mock()
    runtime.store._collection.query.side_effect = RuntimeError("private storage detail")
    with pytest.raises(VectorUnavailable, match="vector query failed"):
        runtime.store.query([1.0, 0.0, 0.0], 1, None)


def test_evaluation_metric_denominators():
    from app.retrieval.evaluate import metrics

    assert metrics(["a"], ["a", "b"], 5)["precision_at_k"] == 0.2
    assert metrics(["a"], ["a", "b"], 5)["recall_at_k"] == 0.5
    assert metrics([], [], 5)["recall_at_k"] is None


def test_failed_vector_write_records_progress_and_is_retryable(
    db_engine, runtime, retrieval_settings, nvd_record
):
    import json

    add_record(db_engine, nvd_record)
    original = runtime.store.upsert
    runtime.store.upsert = Mock(
        side_effect=VectorUnavailable("test vector write failure")
    )
    with pytest.raises(RetrievalError, match="test vector write failure"):
        index_records(db_engine, runtime, retrieval_settings)
    progress = json.loads(
        (
            retrieval_settings.chroma_persist_dir
            / f"{retrieval_settings.chroma_collection}.progress.json"
        ).read_text()
    )
    assert progress["status"] == "failed" and progress["last_success_at"] is None
    assert runtime.store.count() == 0
    runtime.store.upsert = original
    assert index_records(db_engine, runtime, retrieval_settings)["upserted"] == 1


def test_semantic_api_success_contract(
    search_api, runtime, db_engine, retrieval_settings, nvd_record
):
    add_record(db_engine, nvd_record, severity="HIGH", kev=True)
    index_records(db_engine, runtime, retrieval_settings)
    response = search_api.get(
        "/api/search/semantic",
        params={"q": "test", "limit": 1, "severity": "HIGH", "kev_only": "true"},
    )
    assert response.status_code == 200
    hit = response.json()["items"][0]
    assert hit["cve_id"] == nvd_record["id"] and hit["is_kev"] is True
    assert hit["source_references"] == nvd_record["references"]
    assert hit["cosine_similarity"] == pytest.approx(1 - hit["distance"])


def test_pruning_multiple_pages_keeps_remaining_vectors(
    db_engine, runtime, retrieval_settings, nvd_record
):
    for number in range(10001, 10005):
        add_record(db_engine, nvd_record, f"CVE-2025-{number}")
    index_records(db_engine, runtime, retrieval_settings)
    with Session(db_engine) as session, session.begin():
        session.execute(
            delete(Vulnerability).where(
                Vulnerability.cve_id.in_(["CVE-2025-10001", "CVE-2025-10003"])
            )
        )
    result = index_records(db_engine, runtime, retrieval_settings)
    assert result["deleted"] == 2 and result["vector_count"] == 2
    assert set(runtime.store.ids(0, 10)) == {"CVE-2025-10002", "CVE-2025-10004"}
