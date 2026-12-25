"""Local verification of advisory mitigations and archive tamper rejection."""

import hashlib
import json
from unittest.mock import Mock, patch

import pytest

from app.core.config import Settings
from app.ops.backup import TABLES, BackupError, validate_backup
from app.retrieval.vector_store import VectorStore


def test_vector_collection_never_enables_chroma_embedding_functions(tmp_path):
    """Check the application call boundary, not exploitability of all library paths."""
    collection = Mock()
    collection.metadata = {"embedding_signature": "fixture-signature"}
    collection.configuration_json = {"hnsw": {"space": "cosine"}}
    client = Mock()
    client.get_or_create_collection.return_value = collection
    settings = Settings(_env_file=None, chroma_persist_dir=tmp_path / "vectors")
    with patch("chromadb.PersistentClient", return_value=client) as factory:
        store = VectorStore(settings, "fixture-signature")
        assert store.collection is collection
        assert store.collection is collection
    factory.assert_called_once()
    assert factory.call_args.kwargs["path"] == str(tmp_path / "vectors")
    assert factory.call_args.kwargs["settings"].anonymized_telemetry is False
    client.get_or_create_collection.assert_called_once()
    kwargs = client.get_or_create_collection.call_args.kwargs
    assert kwargs["embedding_function"] is None
    assert kwargs["configuration"] == {"hnsw": {"space": "cosine"}}
    assert "embedding_function" not in kwargs["configuration"]


def test_changed_backup_rejected_before_postgres_utility(tmp_path):
    """Same-length mutation defeats size/header checks but must fail SHA-256."""
    archive = tmp_path / "fixture.dump"
    original = b"PGDMP explicitly synthetic backup bytes"
    archive.write_bytes(original)
    archive.with_suffix(".dump.json").write_text(json.dumps({
        "format": "postgresql-custom",
        "revision": "0003",
        "counts": {name: 0 for name in TABLES},
        "bytes": len(original),
        "sha256": hashlib.sha256(original).hexdigest(),
    }))
    archive.write_bytes(original[:-1] + b"X")
    with patch("app.ops.backup.execute") as execute:
        with pytest.raises(BackupError, match="checksum"):
            validate_backup(archive)
    execute.assert_not_called()
