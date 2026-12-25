# API additions (Phases 5A–7)

Phase 7 requires an authenticated cookie session for inventory, alerts, monitoring, reports, settings, semantic search, agents and assistant. All protected mutations require X-CSRF-Token; obtain/rotate it through the auth API. Shared official vulnerability GET routes and health stay public. See auth endpoints/setup. The curl examples below now require your authenticated cookie/CSRF context; they do not bypass authorization.

Existing health, vulnerability, semantic search and assistant routes retain their previous contracts. Interactive request/response schemas: http://127.0.0.1:8000/docs.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| POST | `/api/agents/analyze` | Typed deterministic Research → independent Risk/Remediation workflow |
| GET / POST | `/api/software` | Inventory list (cap 1000) / create |
| PUT / DELETE | `/api/software/{uuid}` | Replace editable fields / remove inventory and current matches |
| GET | `/api/software/{uuid}/matches` | Structured evidence, confirmed/possible/unknown status (cap 1000) |
| GET | `/api/alerts` | `page`, `page_size` 1–100, optional `unread_only` |
| PATCH | `/api/alerts/{uuid}` | `{ "is_read": true }` |
| GET | `/api/monitoring/status` | Persisted preferences, observed heartbeat, last success / next due |
| PATCH | `/api/monitoring/preferences` | Replace validated monitoring preferences; does not start a worker |
| POST | `/api/monitoring/refresh` | Reconcile existing local CVEs; no source requests |
| GET | `/api/monitoring/history` | Latest 50 worker/source runs, persistent source checkpoints |
| GET | `/api/reports/summary` | Stored totals, priorities, remediation evidence, inventory and matches |
| GET | `/api/reports/export.pdf` | In-memory PDF attachment |
| GET | `/api/reports/export.csv` | UTF-8 CSV attachment with formula-prefix protection |
| GET | `/api/settings/status` | Secret-free read-only database/vector/index/provider status |

```bash
curl -sS http://127.0.0.1:8000/api/agents/analyze \
  -H 'Content-Type: application/json' \
  -d '{"query":"command injection vulnerabilities","limit":5,"filters":{"severity":"HIGH","kev_only":false}}'

curl -sS http://127.0.0.1:8000/api/software \
  -H 'Content-Type: application/json' \
  -d '{"name":"My declared software","vendor":"exact_nvd_vendor","product":"exact_nvd_product","installed_version":"1.2.3"}'

curl -fsS http://127.0.0.1:8000/api/reports/export.pdf -o /tmp/vulnwatch-report.pdf
curl -fsS http://127.0.0.1:8000/api/reports/export.csv -o /tmp/vulnwatch-report.csv
```

These software fields are user-declared examples, not assertions that any example product/version is vulnerable. Use actual structured identifiers; omit unknown versions instead of inventing them. `vendor` and `product` must be supplied together; a complete CPE 2.3 can be provided instead. Specific CPE and installed versions must agree.

Agent requests accept a nonblank query up to 2000 characters, limit 1–20, and the existing severity/KEV filter schema. The server controls model/runtime selection; no provider requests occur. Responses include research findings and retrieval metadata, explainable risk findings, explicit-only remediation findings, CVE references, actual stage statuses, mode `deterministic`, `llm_used:false`, generated time and execution duration. Workflow status may be completed, partial, failed or no_evidence. Stage failures/timeouts are structured partial results; input/database/rate-limit errors use the existing `{error:{code,message}}` envelope.

Preferences: `enabled` default false; `interval_seconds` 60–604800 (default 3600); `sync_window_hours` 1–2880 (default 1); `index_after_sync` false. Saved configuration alone is not worker liveness. All API POST/PUT/PATCH bodies have the configured byte cap. Mutating monitoring routes reject unapproved browser origins. Cookie authentication, ownership and administrator checks are implemented; deployment TLS, supervision and production security review remain necessary. Do not expose the development servers publicly.
