from app.core.config import Settings
from app.retrieval.embeddings import Embedder
from app.retrieval.vector_store import VectorStore


class RetrievalRuntime:
    def __init__(self, settings: Settings):
        self.embedder = Embedder(settings)
        self.store = VectorStore(settings, self.embedder.signature)
