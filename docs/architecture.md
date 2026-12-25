# Architecture

VulnWatch AI is a local vulnerability intelligence application with authenticated users and owner-scoped private records. PostgreSQL is authoritative. Chroma contains rebuildable embeddings. Phases 5A/5B operate entirely through deterministic evidence processing; they do not claim LLM-powered reasoning.

```mermaid
flowchart TD
  UI[React / TypeScript dashboard] --> API[FastAPI typed routes]
  API --> PG[(PostgreSQL authoritative data)]
  API --> O[Request-scoped orchestrator]
  O --> R[Research: existing hybrid retrieval]
  R --> PG
  R --> V[(Embedded Chroma / cached MiniLM)]
  R --> E[Validated evidence snapshots]
  E --> K[Risk agent]
  E --> M[Remediation agent]
  K --> C[Consolidated typed results / partial statuses]
  M --> C
  API --> REP[Stored-evidence report service]
  REP --> PDF[In-memory PDF / escaped CSV]
  W[Separate opt-in singleton scheduler] --> S[Existing bounded NVD / CISA sync]
  S --> PG
  W --> MATCH[Exact identity / conservative version matching]
  MATCH --> PG
  W -. optional cached-model indexing .-> V
  API --> CHAT[Existing guarded RAG / disabled-or-configured provider]
```

## Request orchestration

`app/agents/orchestrator.py` awaits Research, then runs independent Risk and Remediation branches concurrently with deep-copied typed evidence. Each stage has an actual start/finish/duration, deadline and sanitized error. A failed branch preserves other findings; failed/empty Research skips downstream stages. No synthetic progress, external action or LLM call occurs. Research uses its own SQL session in a bounded thread worker; cancellation cannot kill a synchronous thread, so the semaphore remains held until that worker exits. SQL connection/source timeouts bound relevant dependencies, while slow model initialization can outlive the response deadline.

Research reuses existing PostgreSQL/Chroma hybrid retrieval and RRF. Exact CVE queries avoid unnecessary embedding work. Advisory references are validated HTTP(S) links; NVD vendor-advisory tags are shown as provenance, not proof of a patch. A shared `evidence_record()` projection feeds agents and reports. Only matching CVE IDs with current cached KEV membership can supply CISA `requiredAction` guidance.

## Explainable priority v1

| Evidence | Custom ordinal priority |
| --- | --- |
| Cached CISA KEV membership | P1 |
| Published CRITICAL or HIGH severity | P2 |
| Missing published severity | NEEDS_REVIEW |
| Published MEDIUM severity | P3 |
| Published LOW or NONE severity | P4 |

This is not an official CVSS score, calibrated exploitation probability or statement of environmental exposure. Published score/severity and known-exploitation membership remain separate fields. Description phrases identify potential impact with exact text snippets. Completeness reports five dimensions (description, score, severity, product metadata, references), plus explicit limitations. Missing product/score data affects confidence/applicability review; it never silently reduces priority or becomes a zero score.

Remediation only reproduces explicit stored CISA actions and extracts fixed-version strings when the action explicitly says fixed/patched/upgrade/update. Negated or instruction-like content cannot become a verified fixed version. Reference bodies are not scraped, executed or interpreted as instructions. These rules require human advisory/context review and do not certify real-world fixes.

## Monitoring and persistence

Alembic `0002` adds inventory, composite-key matches, immutable-history alerts, singleton preferences and monitoring runs. Existing vulnerability/source/checkpoint tables remain intact. Exact structured CPE part/vendor/product matching is preferred. Dotted numeric ranges support explicit inclusive/exclusive boundaries; unsupported vendor ordering returns unknown. Compound applicability and product associations without explicit ranges remain possible. Display-name fuzziness is not used. Confirmed means only the declared version matches a documented constraint. No match is never an assurance of safety.

A dedicated scheduler CLI owns a PostgreSQL session advisory lock, checks its connection before each cycle, and never starts from FastAPI. Collection is disabled by default; enabling preferences does not launch a process. Existing sync locks/checkpoints/rate limits/retries are reused. Matching uses a separate transaction advisory lock; changes and alert creation commit together. Fingerprints and unique event keys prevent duplicate alerts. Local read/unread state persists; no notifications leave the machine. Hard process termination can leave a running history row; the OS releases advisory locks, and existing source checkpoints support restart/retry.

## Reports and service status

Report totals use all stored records; details cap at 200 CVEs (custom-priority order), 1000 software records and 2000 matches. Caps and subset limitations appear in every format. Exports are in-memory only, with fixed filenames and no-store responses. PDFs escape advisory markup; CSVs escape fields and neutralize formula prefixes. PDF built-in fonts replace unsupported characters with `?`; original text remains available in JSON/CSV.

Settings separate sanitized read-only database/vector/provider information from editable persisted monitoring preferences. They never return credentials or infer that a configured key proves working generation. The existing Responses provider is retained for later explicitly approved activation.

See [API guide](api.md), [security review](security-review.md), progress gates, and the README for setup and limitations.


## Phase 7 extension

See [six current Mermaid diagrams](architecture/README.md). Migration 0003 adds users, opaque hashed-token sessions and nullable legacy ownership. Public intelligence remains shared; private inventory/alerts/reports are owner-scoped, and shared scheduler configuration is administrator-controlled. Frontend memory holds CSRF tokens while HttpOnly cookies carry sessions. Local pg_dump/pg_restore operations are an explicit CLI, never a web endpoint, and restore only into newly designated disposable databases. The application remains a local demo requiring deployment-specific hardening; this extension introduces no Ollama or paid model execution.
