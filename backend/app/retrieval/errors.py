class RetrievalError(Exception):
    """Public, sanitized retrieval failure."""


class EmbeddingUnavailable(RetrievalError):
    pass


class VectorUnavailable(RetrievalError):
    pass
