# Opt-in vulnerability monitoring

```mermaid
flowchart TD
  C[Admin saves shared preferences] --> DB[(MonitoringConfig in PostgreSQL)]
  OP[Operator starts separate scheduler CLI] --> LOCK[PostgreSQL singleton advisory lock]
  LOCK --> D{Enabled and due?}
  DB --> D
  D -->|No| WAIT[Record heartbeat and wait]
  D -->|Yes| RUN[Create MonitoringRun]
  RUN --> SYNC[Existing source lock and bounded NVD/CISA synchronization]
  SYNC --> CP[Persist source runs and successful checkpoints]
  CP --> MATCH[Transactional matching reconciliation across owners]
  INV[(User-owned inventory)] --> MATCH
  MATCH --> CONF[Confirmed constraint, possible association or unknown]
  CONF --> AL[Fingerprint-deduplicated owner-scoped local alerts]
  MATCH --> IX{Optional indexing enabled?}
  IX -->|Yes| MODEL[Cached CPU model and index locks]
  MODEL --> V[(Persistent Chroma)]
  IX -->|No| END[Persist cycle status and next due time]
  MODEL --> END
```

Disabled by default. Saving preferences does not launch a process. No email, push, scanning or remediation is performed. Missing matches never establish safety; confirmed only describes a user-declared identity/version satisfying a documented constraint.
