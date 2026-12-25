"""Explicit embeddings only: Chroma must never download its default embedding model."""

import threading

from app.core.config import Settings
from app.retrieval.documents import DOCUMENT_VERSION, Document
from app.retrieval.errors import VectorUnavailable


class VectorStore:
    def __init__(self, settings: Settings, signature: str):
        self.settings, self.signature = settings, signature
        self._client = None
        self._collection = None
        self._lock = threading.Lock()

    @property
    def collection(self):
        with self._lock:
            if self._collection is None:
                try:
                    import chromadb
                    from chromadb.config import Settings as ChromaSettings

                    self.settings.chroma_persist_dir.mkdir(parents=True, exist_ok=True)
                    self._client = chromadb.PersistentClient(
                        path=str(self.settings.chroma_persist_dir),
                        settings=ChromaSettings(anonymized_telemetry=False),
                    )
                    collection = self._client.get_or_create_collection(
                        self.settings.chroma_collection,
                        embedding_function=None,
                        configuration={"hnsw": {"space": "cosine"}},
                        metadata={
                            "embedding_signature": self.signature,
                            "document_version": DOCUMENT_VERSION,
                        },
                    )
                    if collection.metadata.get("embedding_signature") != self.signature:
                        raise VectorUnavailable(
                            "Collection uses a different embedding configuration. Choose a new CHROMA_COLLECTION and reindex; do not mix embedding spaces."
                        )
                    if (
                        collection.configuration_json.get("hnsw", {}).get("space")
                        != "cosine"
                    ):
                        raise VectorUnavailable(
                            "Collection distance configuration is incompatible; use a new cosine collection."
                        )
                    self._collection = collection
                except VectorUnavailable:
                    raise
                except Exception:
                    raise VectorUnavailable(
                        "Local vector database unavailable. Check Chroma storage permissions and configuration."
                    ) from None
            return self._collection

    def count(self) -> int:
        try:
            return self.collection.count()
        except VectorUnavailable:
            raise
        except Exception:
            raise VectorUnavailable(
                "Unable to read the local vector collection."
            ) from None

    def existing(self, ids: list[str]) -> dict[str, dict]:
        try:
            result = self.collection.get(ids=ids, include=["metadatas"])
            return dict(zip(result["ids"], result["metadatas"], strict=True))
        except VectorUnavailable:
            raise
        except Exception:
            raise VectorUnavailable(
                "Unable to read vector synchronization metadata."
            ) from None

    def upsert(self, documents: list[Document], embeddings: list[list[float]]):
        try:
            self.collection.upsert(
                ids=[doc.id for doc in documents],
                documents=[doc.text for doc in documents],
                metadatas=[doc.metadata for doc in documents],
                embeddings=embeddings,
            )
        except VectorUnavailable:
            raise
        except Exception:
            raise VectorUnavailable(
                "Vector upsert failed. Retry indexing; completed batches are safe to reuse."
            ) from None

    def ids(self, offset: int, limit: int) -> list[str]:
        try:
            return self.collection.get(offset=offset, limit=limit, include=[])["ids"]
        except Exception:
            raise VectorUnavailable(
                "Unable to enumerate vectors for deletion reconciliation."
            ) from None

    def delete(self, ids: list[str]):
        if ids:
            try:
                self.collection.delete(ids=ids)
            except Exception:
                raise VectorUnavailable(
                    "Vector deletion failed; retry indexing to reconcile."
                ) from None

    def query(self, embedding: list[float], limit: int, where: dict | None):
        try:
            kwargs = {
                "query_embeddings": [embedding],
                "n_results": limit,
                "include": ["distances", "metadatas"],
            }
            if where is not None:
                kwargs["where"] = where
            return self.collection.query(**kwargs)
        except VectorUnavailable:
            raise
        except Exception:
            raise VectorUnavailable(
                "Semantic vector query failed. Check the local index and rerun indexing if needed."
            ) from None


def metadata_filter(severity: str | None, kev_only: bool | None) -> dict | None:
    clauses = []
    if severity:
        clauses.append({"severity": {"$eq": severity}})
    if kev_only is not None:
        clauses.append({"is_kev": {"$eq": kev_only}})
    return {"$and": clauses} if len(clauses) > 1 else clauses[0] if clauses else None
