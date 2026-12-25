# Hybrid retrieval and guarded generation

```mermaid
flowchart TD
  Q[Authenticated question and bounded history] --> V[Input, session, CSRF and rate validation]
  V --> K[PostgreSQL keyword candidates]
  V --> S[Chroma query with CPU embedding]
  S --> H[Hydrate and validate current PostgreSQL records]
  K --> R[Reciprocal rank fusion and deduplication]
  H --> R
  R --> E[Bounded evidence selection]
  E --> N{Sufficient evidence?}
  N -->|No| I[Explicit insufficient-evidence response without generation]
  N -->|Yes| P[System prompt plus untrusted advisory data]
  P --> A[Configured provider interface]
  A -->|Disabled or unavailable| ERR[Structured error]
  A -->|Generated structured claims| C[CVE, source and exact-quote validation]
  C --> AN[Canonical answer and server-resolved citations]
```

Exact CVE queries can use PostgreSQL directly. Vector failures degrade to available keyword evidence. RRF uses `sum(1/(60+rank))`; cosine distance is not a probability. This diagram describes implemented control flow, not verified live generation quality. No provider requests were made in Phase 7.
