# Historical Phase 6 security review (2026-11-06)

Phase 7 implements authentication, ownership and local recovery described in 7A verification and 7B verification. Dependency findings below remain unresolved; deployment hardening is still pending.

This is a scoped engineering review and dependency audit, not a penetration test or production certification. No vulnerability scanning, remediation commands, paid API calls or external notifications were performed.

Verified controls:

- `.env` files, model caches, Chroma storage, local report output and temporary files are ignored. No API keys are returned by service status; only credential presence and server-selected model configuration are exposed. Sentinel-secret tests verify this boundary.
- Typed requests constrain input sizes and identifiers. All API POST/PUT/PATCH bodies are bounded before parsing. Inventory/alert/preference mutations reject unapproved browser origins. CORS permits only configured local frontend origins; CORS does not replace authentication.
- SQLAlchemy uses bound parameters and fixed model fields. UUID paths, exact product identities and explicit version constraints prevent arbitrary SQL/query construction.
- PDF text escapes markup and does not execute or fetch advisory links. CSV uses the standard writer, UTF-8 BOM, and apostrophe-prefixing for formula-like/control-prefixed cells. Response filenames are fixed and exports are generated in memory with `no-store` and `nosniff` headers.
- Unexpected error logging now records exception type only, preventing tracebacks/SQL parameters from leaking input or database details. Client errors remain sanitized. No credentials were printed or committed.
- Existing bounded retrieval, untrusted-data prompts, source/quote checks and provider timeouts remain. Deterministic agents never invoke the LLM provider. Source text can neither schedule jobs nor execute remediation. Regex injection checks are a defense layer, not a proof that all misleading text is detected.
- The scheduler is separate from API reload workers and disabled in persisted configuration. PostgreSQL session locks prevent duplicate workers; a guard connection check stops execution if the lock session is lost. Existing source locks protect sync/index overlap and transactional locks protect matching. No external messaging integrations exist.

## Dependency audit: unresolved findings

`npm audit --json` reported **zero** frontend vulnerabilities. `pip-audit` against the locked runtime export reported five entries, representing **four distinct ChromaDB advisories** (one duplicated ID). See machine-readable summary.

| Advisory | Described boundary | Listed patched version |
| --- | --- | --- |
| [CVE-2026-45829 / GHSA-f4j7-r4q5-qw2c](https://github.com/advisories/GHSA-f4j7-r4q5-qw2c) | Server collection creation / remote-code embedding configuration | None |
| [CVE-2026-45833 / GHSA-36p7-vc44-83pf](https://github.com/advisories/GHSA-36p7-vc44-83pf) | Server collection update / remote-code configuration | None |
| [CVE-2026-45831 / GHSA-xph7-9rjv-w5fr](https://github.com/advisories/GHSA-xph7-9rjv-w5fr) | Server authorization resource scope | None |
| [CVE-2026-45830 / GHSA-2wm9-hf6c-p5cr](https://github.com/advisories/GHSA-2wm9-hf6c-p5cr) | Server cross-tenant authorization | None |

The installed version is ChromaDB 1.5.9. The advisory pages list affected ranges through 1.5.9 and no patched version as of this review. This application uses only a local embedded `PersistentClient`, supplies its own numeric embeddings, passes `embedding_function=None`, and exposes no Chroma HTTP server, collection mutation API, tenant API or remote-code configuration. **Our inference:** the described network/server attack paths are not directly exposed by this architecture. This does not prove the dependency safe. Keep it local and single-user; reevaluate upgrades or replacement before any deployment or Chroma server exposure. No unsupported “fixed” version was invented or blindly installed.

## Remaining deployment work

Authentication/authorization, CSRF and tested local backup/disposable restore are now implemented. TLS deployment, deployment-specific CORS, service/process supervision, data retention, load testing and a patched/reassessed vector dependency remain pending. Inventory and report exports may contain sensitive operational information; store/share them deliberately. Scheduler/database failure recovery is tested with mocks/isolated PostgreSQL, not a sustained production workload. Human review of advisory context and environmental applicability remains necessary.


## Phase 8B update (2026-11-07)

See current security audit. Global run details are now admin-only; negated/conflicting fix wording cannot create verified version claims. Four ChromaDB advisories still have no listed patch. Embedded use reduces the exposed application surface but does not prove the dependency safe. Fresh registry-wide Python auditing and PostgreSQL/browser verification are blocked/unavailable; the portable test gate and static checks are documented separately.

## Phase 8F follow-up

Fresh regression run: 182 backend passed with five PostgreSQL-only skips; 34 frontend passed; lint/build passed. Added explicit Chroma embedding-function configuration and same-length backup-tamper rejection regressions. Existing private backup SHA-256/header/listing validated without restoring it. GitHub advisories were reopened: installed Chroma 1.5.9 remains in all four affected ranges with no listed patched version. Embedded use is a mitigation boundary, not immunity; no upgrade or vector mutation was attempted. PostgreSQL and loopback permission denials persist; browser, actual migration drift and disposable recovery remain unverified. See Phase 8F report and advisory references. Ruff/fresh Python dependency auditing remain unavailable.
