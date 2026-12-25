# VulnWatch AI

A vulnerability advisory monitor that combines NVD records and CISA KEV data with hybrid search and evidence-based risk and remediation guidance. Text generation is optional and disabled by default.

## Objectives and features

- Preserve official CVE identifiers, references, nullable CVSS data and CISA KEV metadata in PostgreSQL.
- Explore stored vulnerabilities using keyword and CPU embedding search; combine evidence with reciprocal rank fusion.
- Coordinate deterministic Research, Risk and Remediation agents with typed results, deadlines and partial-failure reporting.
- Track owned software, evidence-based matches and deduplicated local alerts. No match does not establish safety.
- Export evidence reports as PDF and CSV, with spreadsheet formula protection.
- Authenticate users with Argon2id passwords, revocable server sessions, HttpOnly cookies, CSRF and ownership checks.
- Support bounded manual collection, an opt-in separate scheduler, and private local backup tooling.

The existing guarded OpenAI Responses adapter is retained but live generation is **unverified**. Phase 8 invoked no OpenAI/Ollama service, generated no answers, downloaded no model, and made no paid requests. Deterministic agents do not use an LLM.

## Technology and architecture

React, TypeScript, Vite, Tailwind; Python 3.12+, FastAPI, SQLAlchemy, Alembic, PostgreSQL; embedded persistent ChromaDB; Sentence Transformers and CPU PyTorch; ReportLab; Argon2id.

PostgreSQL is authoritative. Chroma stores rebuildable public CVE documents and explicit vectors; it stores no account/session data. The cached model is `sentence-transformers/all-MiniLM-L6-v2`, revision `1110a243fdf4706b3f48f1d95db1a4f5529b4d41`. Hybrid retrieval merges keyword and hydrated semantic candidates using `sum(1/(60+rank))`. Cosine distance is not a probability. Research selects evidence, then independent Risk and Remediation stages run concurrently. Risk priority is an application rule, not official CVSS or proof of organizational exposure. Remediation requires explicit stored evidence; a reference link alone does not verify a fix.

See [six implementation-based architecture diagrams](docs/architecture/README.md), [security review](docs/security-review.md), and development progress. The isolated demo uses SQLite and its own Chroma directory; normal operation uses PostgreSQL.

## Installation and configuration

Use Python 3.12+, Node.js compatible with the frontend manifest, npm, uv, and PostgreSQL. On macOS Apple Silicon, install the prerequisites yourself if needed:

```bash
brew install uv postgresql@17
brew services start postgresql@17
createdb vulnwatch
cd "/path/to/VulnWatch-AI"
cp .env.example backend/.env
cd backend
uv sync --locked
```

Edit `backend/.env` locally. Set `DATABASE_URL` for your existing database, for example a local Unix-socket URL `postgresql+psycopg:///vulnwatch?host=/tmp` when configured for your macOS role. Set `LLM_PROVIDER=disabled`, `EMBEDDING_LOCAL_FILES_ONLY=true`, and keep monitoring disabled. Never put credentials in frontend variables. Preserve existing configuration when upgrading; do not overwrite an existing `.env` with the copy command.

For an initialized, backed-up database, apply the additive migrations explicitly:

```bash
.venv/bin/alembic upgrade head
.venv/bin/alembic current
.venv/bin/alembic check
cd ../frontend
npm ci
```

The locked installations and live PostgreSQL migration checks were not freshly verified in the restricted Phase 8 environment. Model-dependent features require the previously cached embedding model. This assignment did not download it. Cache and vector paths default to backend `.models` and `.data/chroma`; configure them using `.env.example`.

## Start locally, without generation

Backend terminal:

```bash
cd "/path/to/VulnWatch-AI/backend"
LLM_PROVIDER=disabled EMBEDDING_LOCAL_FILES_ONLY=true .venv/bin/python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000 --no-proxy-headers
```

Frontend terminal:

```bash
cd "/path/to/VulnWatch-AI/frontend"
npm run dev -- --host 127.0.0.1
```

Use the frontend URL printed by Vite. Keep hostname consistent with configured CORS origins. Register your own local account. Registration does not grant administrator access; shared monitoring preference changes require explicit operator administration. Do not enable scheduling during a demonstration. See isolated demo instructions for ports 8001/5174 and sample inventory clearly marked hypothetical.

Manual collection and indexing (operator actions, not run against development data during Phase 8):

```bash
cd backend
.venv/bin/python -m app.services.sync --hours 1
HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 .venv/bin/python -m app.retrieval.index
```

## API

| Area | Routes |
| --- | --- |
| Health and shared intelligence | `GET /api/health`, `/api/vulnerabilities`, `/api/vulnerabilities/stats`, `/api/vulnerabilities/kev`, `/api/vulnerabilities/{cve_id}` |
| Authentication | `/api/auth/session`, `/api/auth/register`, `/api/auth/login`, `/api/auth/logout` |
| Authenticated retrieval and analysis | `GET /api/search/semantic`, `POST /api/agents/analyze`, `POST /api/assistant/chat` |
| Owned inventory, alerts, reports and settings | Inspect the running backend's `/docs` for exact methods and schemas |

Cookie-authenticated mutations require the session CSRF header. Public vulnerability reads expose shared official intelligence; owned records remain scoped even for administrators. Disabled generation returns a structured error rather than a fabricated answer. Consult historical configuration/API details and current OpenAPI for additional routes.

## Testing and measured evaluation

From the project root, use a **new** scratch name each run:

```bash
mkdir -p .work/tmp
TMPDIR="$PWD/.work/tmp" HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 VULNWATCH_OFFLINE_TESTS=1 backend/.venv/bin/python -m pytest backend/tests -q --basetemp="$PWD/.work/pytest-new-run"
cd frontend
npm test -- --run
npm run lint
npm run build
```

Do not set `TEST_DATABASE_URL` unless deliberately operating a disposable PostgreSQL test database: existing PostgreSQL fixtures manage disposable schemas. Phase 8 did not run those destructive fixture operations. Do not globally override `LLM_PROVIDER` in tests: provider-specific tests use mocks. The offline socket guard prevents live outbound calls.

Final Phase 8 results: **180 backend passed, 5 PostgreSQL-only skipped; 34 frontend passed; lint and production build passed**. Python source parsing and offline migration SQL generation passed; Ruff and a fresh Python dependency audit were unavailable. No live PostgreSQL or fresh browser verification was possible under the sandbox.

Offline evaluation used 39 historical official-source CVEs, 11 queries, binary exploratory judgments and three warmed CPU runs:

| Strategy | Precision@5 | Recall@5 | MRR@5 | nDCG@5 |
| --- | ---: | ---: | ---: | ---: |
| Keyword substring | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| Semantic | 0.4000 | 0.2845 | 0.7222 | 0.6075 |
| Hybrid | 0.4000 | 0.3372 | 0.7222 | 0.6359 |

These full-sentence queries disadvantage literal substring search. Labels are not independent human ground truth, the corpus has no positive KEV examples, and metadata-predicate tasks can be trivial. These results do not prove general superiority or answer quality. Eight deterministic agent probe groups passed. [Method, latency, charts, raw results and reproduction](docs/phase8c-rag-agent-evaluation.md).

## Security and limitations

Four reviewed ChromaDB 1.5.9 advisories remain unresolved; the audit found no documented patched version. Embedded use and explicit vectors reduce exposed paths but do not establish complete immunity. Do not expose a Chroma server or accept arbitrary embedding configuration. Detailed advisory and reachability review.

Phase 8 fixed non-admin monitoring-detail disclosure, negated fixed-version claims, and unreported incompatible CVSS evidence. Local rate limiting is not distributed infrastructure. Production HTTPS, proxy configuration, account administration, secret rotation, dependency remediation, backup recovery, accessibility, and deployment security need separate verification. Fresh PostgreSQL migrations/locks/recovery and browser checks at 1440/1024/768/390 remain blocked in this run. Historical Phase 7 checks are not presented as new evidence.

No scanning, external notifications, autonomous remediation, deployment or GitHub push is implemented by this assignment. Future local-LLM/Ollama integration requires a separately configured provider, citation/groundedness evaluation, latency/cost controls and security review; it is not implemented or verified here.


## Documentation

[Architecture](docs/architecture/README.md) · [API](docs/api.md) · [Security](docs/security-review.md) · [Retrieval evaluation](docs/phase8c-rag-agent-evaluation.md)
