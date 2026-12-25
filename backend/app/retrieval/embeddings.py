"""One lazy model per runtime; token-aware chunk pooling avoids silent tail truncation."""

import hashlib
import json
import os
import threading
import time

from app.core.config import Settings
from app.retrieval.errors import EmbeddingUnavailable

EMBEDDING_VERSION = "token-chunks-mean-l2-v1"


class Embedder:
    def __init__(self, settings: Settings, factory=None):
        self.settings = settings
        self._factory = factory
        self._model = None
        self._lock = threading.Lock()
        self._retry_after = 0.0

    def _load(self):
        if self._model is None:
            if time.monotonic() < self._retry_after:
                raise EmbeddingUnavailable(
                    "Embedding model unavailable; retry in one minute or run the indexing command to check the model cache."
                )
            try:
                if self._factory is None:
                    os.environ.setdefault("HF_HUB_DISABLE_TELEMETRY", "1")
                    import torch
                    from sentence_transformers import SentenceTransformer

                    torch.set_num_threads(self.settings.embedding_threads)
                    factory = SentenceTransformer
                else:
                    factory = self._factory
                self.settings.embedding_cache_dir.mkdir(parents=True, exist_ok=True)
                self._model = factory(
                    self.settings.embedding_model,
                    revision=self.settings.embedding_revision,
                    device=self.settings.embedding_device,
                    cache_folder=str(self.settings.embedding_cache_dir),
                    local_files_only=self.settings.embedding_local_files_only,
                    trust_remote_code=False,
                )
            except Exception:
                self._retry_after = time.monotonic() + 60
                raise EmbeddingUnavailable(
                    "Embedding model initialization failed. Check model/revision, network access, and the configured cache directory."
                ) from None
        return self._model

    @property
    def signature(self) -> str:
        return hashlib.sha256(
            json.dumps(
                {
                    "model": self.settings.embedding_model,
                    "revision": self.settings.embedding_revision,
                    "algorithm": EMBEDDING_VERSION,
                    "device": self.settings.embedding_device,
                },
                sort_keys=True,
            ).encode()
        ).hexdigest()

    def encode(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        with (
            self._lock
        ):  # Serialize initialization and CPU inference under concurrent requests.
            model = self._load()
            try:
                import numpy as np

                chunks, spans = [], []
                width = max(8, min(int(model.max_seq_length), 512) - 2)
                for text in texts:
                    token_ids = model.tokenizer.encode(
                        text, add_special_tokens=False, truncation=False, verbose=False
                    )
                    start = len(chunks)
                    for offset in range(0, max(1, len(token_ids)), width):
                        chunks.append(
                            model.tokenizer.decode(
                                token_ids[offset : offset + width],
                                skip_special_tokens=True,
                            )
                        )
                    spans.append((start, len(chunks)))
                vectors = np.asarray(
                    model.encode(
                        chunks,
                        batch_size=self.settings.embedding_batch_size,
                        normalize_embeddings=True,
                        convert_to_numpy=True,
                        show_progress_bar=False,
                    ),
                    dtype=np.float32,
                )
                result = []
                for start, end in spans:
                    pooled = vectors[start:end].mean(axis=0)
                    norm = np.linalg.norm(pooled)
                    if not np.isfinite(pooled).all() or norm <= 0:
                        raise ValueError("Invalid embedding output")
                    result.append((pooled / norm).tolist())
                return result
            except Exception:
                raise EmbeddingUnavailable(
                    "Embedding generation failed; no successful indexing checkpoint was recorded for this batch."
                ) from None
