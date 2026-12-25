# Phase 8C — no-generation retrieval and agent evaluation (2026-11-07)

Measured on 39 checked-in CVEs, 11 queries, cached sentence-transformers/all-MiniLM-L6-v2 on cpu with 2 threads. No language-model download, OpenAI call, Ollama call or answer generation occurred.

## Dataset and judgments

Snapshot of 39 official NVD records already stored during Phase 2; no synthetic production records.
Corpus SHA-256: `af8ffb9cee9bace20670a13646c8e73985938a6323c23a73f7db383411968a2c`.

Existing attack-pattern judgments are agent-authored exploratory binary labels from the prior snapshot, not independent human assessments. Additional labels are explicit reproducible metadata predicates for critical/high severity, absent CVSS, missing structured version constraints and absent trusted remediation actions. Unrelated cooking and empty-positive KEV queries are retained. No real positive KEV record exists; a clearly labeled synthetic KEV case tests deterministic priority separately. Current official records were not re-fetched; the corpus is a bounded historical snapshot with preserved source URLs, not a fresh full-NVD sample.

## Method

Same query text/corpus, no curated keyword substitutions or test-label tuning. Binary labels, P@K divides by K; Recall/MRR/nDCG null for no-positive queries. MRR is truncated at K; nDCG uses log2(rank+1). Macro recall/MRR/nDCG exclude undefined queries. Keyword substring and semantic raw-distance behaviors are preserved; hybrid retains its configured cutoff and RRF. Three warmed retrieval runs per query; setup separate. Synthetic adversarial cases excluded from retrieval metrics.

No-positive queries contribute zero precision; recall, MRR and nDCG are undefined and excluded from those macro means. Missing slots still divide precision by K. Keyword is the existing literal full-query substring search; broad sentences often have no exact match. This is a product behavior limitation, not evidence that keyword lookup/CVE search never works. The same query text and corpus were used for every primary strategy. No curated keyword substitution or label-based reranking was introduced.

| Strategy | P@5 | R@5 | MRR@5 | nDCG@5 | Median ms | p95 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| keyword | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.62 | 1.81 |
| semantic | 0.4000 | 0.2845 | 0.7222 | 0.6075 | 13.55 | 17.66 |
| hybrid | 0.4000 | 0.3372 | 0.7222 | 0.6359 | 19.58 | 23.67 |

K=1 and K=3, all individual ranked identifiers, labels and three-run latencies are in raw results.

!Measured retrieval metrics

!Measured retrieval latency

## Agents, safety and performance

Agent probe groups: 8; all recorded checks passed: **True**. Median measured normal orchestration latency: **21.82 ms**. Index/model setup: **11506.93 ms** (separate from warmed latency). Process peak RSS: **662.5 MiB**, includes Python/ML/vector libraries and is not exclusive model memory.

Index first upserts: 39; repeat upserts: 0; unchanged: 39; vector count: 39. Production index/database were not modified.

Checked real Research/Risk/Remediation stages, reference membership/CVE uniqueness, missing exact IDs, uncertainty about exposure and no inferred patches. Explicit synthetic cases test malicious instructions appended to a disposable copied record (excluded), inconsistent score/severity, citation acceptance/wrong-CVE rejection, deadlines, partial failures and KEV priority. Citation tests construct typed validation inputs directly; they do not mock or invoke an LLM. Synthetic mutations never enter the primary metric corpus or development database.

Evaluation exposed an evidence-quality gap: incompatible published score/severity values were not flagged. Risk findings now warn of the conflict while preserving both original values and avoiding environmental-exposure assertions. HIGH scores through 10 remain accepted to accommodate CVSS v2; no automatic score correction or fabricated authoritative severity is applied.

## Reproduce

```bash
cd backend
HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 .venv/bin/python -m app.evaluation.release \
  --work ../.work/evaluation-new-run --output ../docs/phase8/8c-new-run.json
```

The work directory must be new, inside the project, and is retained rather than deleted. The pinned embedding model must already be cached in backend/.models; download is disabled. The evaluator uses an isolated SQLite corpus and separate persistent Chroma directory. PostgreSQL lock/migration behavior is not covered by this evaluation. Plot with `MPLCONFIGDIR=.cache/matplotlib python3 scripts/plot_evaluation.py` when Matplotlib is installed; plots consume recorded values only.

## Limits

These are small-corpus exploratory retrieval measurements, not a claim of universal hybrid/semantic superiority. Metadata predicate queries and all-relevant remediation queries can be trivial, while full-sentence substring keyword baselines can be disadvantaged. There is no independent assessor, external holdout corpus, statistically powered relevance study, live generated-answer assessment or verified production latency. Prompt-pattern exclusion tests do not establish complete injection resistance. PostgreSQL/browser gates remain blocked separately.
