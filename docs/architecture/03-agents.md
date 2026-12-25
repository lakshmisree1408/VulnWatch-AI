# Deterministic multi-agent orchestration

```mermaid
sequenceDiagram
  participant U as Authenticated user
  participant API as POST /api/agents/analyze
  participant O as AgentOrchestrator
  participant R as ResearchAgent
  participant K as RiskAnalysisAgent
  participant M as RemediationAgent
  U->>API: Query, limit and optional filters
  API->>API: Session, CSRF, validation and request limits
  API->>O: Typed AnalysisRequest
  O->>R: Bounded hybrid retrieval
  R-->>O: Validated evidence snapshots and references
  alt Evidence available
    par Independent risk stage
      O->>K: Deep-copied ResearchFindings
      K-->>O: Published severity, custom priority, uncertainty
    and Independent remediation stage
      O->>M: Deep-copied ResearchFindings
      M-->>O: Explicit stored actions or unavailable
    end
  else Missing evidence or research failure
    O->>O: Skip dependent stages with structured statuses
  end
  O-->>API: Completed, partial, failed or no_evidence
  API-->>U: Actual stage timings and evidence references
```

Each stage has a deadline and sanitized failure metadata. A failed independent stage preserves the other result. These agents do not call an LLM, fetch advisory bodies or execute actions.
