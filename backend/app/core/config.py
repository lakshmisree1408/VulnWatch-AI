from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=Path(__file__).resolve().parents[2] / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )
    app_name: str = "VulnWatch AI"
    environment: Literal["development", "test", "production"] = "development"
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]
    # SecretStr prevents accidental repr/log disclosure. No default credentials.
    database_url: "SecretStr | None" = None
    nvd_api_key: "SecretStr | None" = None
    sync_window_days: float = Field(default=1, ge=1 / 24, le=120)
    sync_max_pages: int = Field(default=10, ge=1, le=100)
    nvd_max_records: int = Field(default=10000, ge=1, le=20000)
    nvd_page_size: int = Field(default=200, ge=1, le=2000)
    source_timeout_seconds: float = Field(default=30, ge=1, le=120)
    source_max_attempts: int = Field(default=3, ge=1, le=5)

    @field_validator("database_url")
    @classmethod
    def postgres_only(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None and not value.get_secret_value().startswith(
            "postgresql+psycopg://"
        ):
            raise ValueError("DATABASE_URL must use postgresql+psycopg://")
        return value

    embedding_model: str = "sentence-transformers/all-MiniLM-L6-v2"
    embedding_revision: str = Field(
        default="1110a243fdf4706b3f48f1d95db1a4f5529b4d41", pattern=r"^[0-9a-f]{40}$"
    )
    embedding_device: Literal["cpu", "mps", "cuda"] = "cpu"
    embedding_cache_dir: Path = Path(__file__).resolve().parents[2] / ".models"
    embedding_local_files_only: bool = False
    embedding_batch_size: int = Field(default=16, ge=1, le=128)
    embedding_threads: int = Field(default=2, ge=1, le=16)
    chroma_persist_dir: Path = Path(__file__).resolve().parents[2] / ".data" / "chroma"
    chroma_collection: str = Field(
        default="vulnwatch_vulnerabilities_v1",
        pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]{2,62}$",
    )
    index_batch_size: int = Field(default=32, ge=1, le=200)

    @field_validator("embedding_cache_dir", "chroma_persist_dir")
    @classmethod
    def resolve_local_paths(cls, value: Path) -> Path:
        return (
            (Path(__file__).resolve().parents[2] / value).resolve()
            if not value.is_absolute()
            else value.resolve()
        )

    # Generation is opt-in. Selecting Ollama never falls back to a paid provider.
    llm_provider: Literal["openai", "ollama", "disabled"] = "disabled"
    openai_api_key: SecretStr | None = None
    llm_model: str = Field(
        default="gpt-4.1-mini-2025-04-14", min_length=1, max_length=100
    )
    llm_timeout_seconds: float = Field(default=20, ge=1, le=60)
    llm_total_timeout_seconds: float = Field(default=45, ge=1, le=120)
    llm_max_attempts: int = Field(default=2, ge=1, le=3)
    llm_max_output_tokens: int = Field(default=1200, ge=256, le=2400)
    ollama_base_url: str = Field(default="http://127.0.0.1:11434", max_length=2048)
    ollama_model: str = Field(default="qwen3:4b", min_length=1, max_length=100)
    ollama_connect_timeout_seconds: float = Field(default=3, ge=0.1, le=10)
    ollama_timeout_seconds: float = Field(default=60, ge=1, le=300)
    ollama_total_timeout_seconds: float = Field(default=120, ge=1, le=600)
    ollama_max_response_bytes: int = Field(default=131072, ge=4096, le=262144)
    ollama_num_ctx: int = Field(default=8192, ge=2048, le=16384)
    rag_keyword_limit: int = Field(default=12, ge=1, le=30)
    rag_semantic_limit: int = Field(default=12, ge=1, le=30)
    rag_evidence_limit: int = Field(default=4, ge=1, le=8)
    rag_rrf_k: int = Field(default=60, ge=1, le=100)
    rag_max_distance: float = Field(default=0.70, ge=0, le=2)
    rag_prompt_max_bytes: int = Field(default=20000, ge=6000, le=40000)
    chat_requests_per_minute: int = Field(default=6, ge=1, le=60)
    chat_global_requests_per_minute: int = Field(default=30, ge=1, le=120)
    chat_max_concurrent: int = Field(default=2, ge=1, le=4)
    chat_max_body_bytes: int = Field(default=65536, ge=8192, le=131072)

    agent_timeout_seconds: float = Field(default=15, ge=0.05, le=120)

    session_hours: int = Field(default=8, ge=1, le=168)
    session_cookie_secure: bool = False  # Always forced true in production.
    auth_requests_per_minute: int = Field(default=10, ge=2, le=30)
    allowed_hosts: list[str] = ["localhost", "127.0.0.1", "testserver"]

    @field_validator("cors_origins")
    @classmethod
    def explicit_origins(cls, values):
        from urllib.parse import urlsplit

        for value in values:
            parsed = urlsplit(value)
            if (
                parsed.scheme not in ("http", "https")
                or not parsed.hostname
                or parsed.username
                or parsed.password
                or parsed.path
                or parsed.query
                or parsed.fragment
            ):
                raise ValueError(
                    "CORS origins must be explicit HTTP(S) origins without paths or credentials"
                )
        return values

    @model_validator(mode="after")
    def production_transport(self):
        if self.environment == "production" and (
            any(not origin.startswith("https://") for origin in self.cors_origins)
            or "*" in self.allowed_hosts
        ):
            raise ValueError(
                "Production requires HTTPS frontend origins and explicit allowed hosts"
            )
        return self
