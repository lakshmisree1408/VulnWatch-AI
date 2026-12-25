# Database and service relationships

```mermaid
erDiagram
  USERS ||--o{ AUTH_SESSIONS : authenticates
  USERS o|--o{ SOFTWARE_INVENTORY : owns
  USERS o|--o{ ALERTS : owns
  SOFTWARE_INVENTORY ||--o{ SOFTWARE_MATCHES : has
  VULNERABILITIES ||--o{ SOFTWARE_MATCHES : supports
  SOFTWARE_INVENTORY o|--o{ ALERTS : references
  USERS {
    string id PK
    string username UK
    string password_hash
    boolean is_admin
  }
  AUTH_SESSIONS {
    string token_hash PK
    string user_id FK
    string csrf_token
    datetime expires_at
    datetime revoked_at
  }
  SOFTWARE_INVENTORY {
    string id PK
    string owner_id FK
    string vendor
    string product
    string installed_version
    string cpe23
  }
  SOFTWARE_MATCHES {
    string software_id PK,FK
    string cve_id PK,FK
    string status
    string fingerprint
  }
  ALERTS {
    string id PK
    string owner_id FK
    string software_id FK
    string cve_id
    string dedup_key UK
    boolean is_read
  }
  VULNERABILITIES {
    string cve_id PK
    float cvss_score
    boolean is_kev
    json affected_software
    json source_references
  }
```

Migration 0001 also provides independent `kev_entries`, `sync_states` and `sync_runs`; migration 0002 adds `monitoring_config` and `monitoring_runs`; 0003 adds users/sessions/ownership. KEV cache membership is joined by CVE ID in application sync logic, not a database FK. Alerts retain CVE text/history and nullable software IDs after deletion; their independent owner remains. Nullable owners preserve legacy rows without exposing them to newly registered users. Reports join owned software/matches with shared intelligence; Chroma holds only derived public CVE documents, not user/session data.
