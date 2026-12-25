import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { Network } from "lucide-react";
import { analyzeAgents } from "../platformApi";
import type { AnalysisResponse } from "../platformApi";
import { SeverityBadge } from "./VulnerabilityTable";
import { ReferenceLinks } from "./ReferenceLinks";
import { VulnerabilityDetail } from "./VulnerabilityDetail";
export function AgentAnalysis() {
  const [query, setQuery] = useState("");
  const [result, setResult] = useState<AnalysisResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const active = useRef<AbortController | null>(null);
  useEffect(() => () => active.current?.abort(), []);
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!query.trim() || loading) return;
    const controller = new AbortController();
    active.current = controller;
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const data = await analyzeAgents(query.trim(), controller.signal);
      if (!controller.signal.aborted) setResult(data);
    } catch (failure: unknown) {
      if (!controller.signal.aborted)
        setError(
          failure instanceof Error ? failure.message : "Analysis failed.",
        );
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }
  return (
    <section className="panel">
      <div className="panel-heading">
        <div>
          <h2>
            <Network size={17} /> Multi-Agent Analysis
          </h2>
          <p>Deterministic evidence processing · no LLM calls</p>
        </div>
      </div>
      <form className="analysis-form" onSubmit={submit}>
        <label htmlFor="agent-query">Analysis request</label>
        <textarea
          id="agent-query"
          maxLength={2000}
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Enter a CVE ID or a vulnerability topic"
        />
        <button className="button primary" disabled={loading || !query.trim()}>
          Analyze evidence
        </button>
      </form>
      {loading && (
        <p className="data-message" role="status">
          Analysis request is running. Individual agent outcomes are shown when
          the server returns; progress is not simulated.
        </p>
      )}
      {error && (
        <p className="data-message error" role="alert">
          {error}
        </p>
      )}
      {result && (
        <div className="analysis-results">
          <div className="data-message">
            <strong>Workflow: {result.status}</strong>
            <p>
              Deterministic · LLM used: no ·{" "}
              {(result.duration_ms / 1000).toFixed(2)}s
            </p>
          </div>
          <div className="agent-statuses">
            {result.executions.map((stage) => (
              <div key={stage.agent}>
                <strong>{stage.agent}</strong>
                <span>
                  {stage.status} · {stage.duration_ms.toFixed(0)}ms
                </span>
                {stage.error && <p>{stage.error.message}</p>}
              </div>
            ))}
          </div>
          {result.research?.retrieval && <section className="data-message" aria-label="Retrieval evidence selection"><strong>Hybrid retrieval · reciprocal rank fusion (k={result.research.retrieval.rrf_k})</strong><p>Keyword candidates: {result.research.retrieval.keyword_candidates} · Semantic candidates: {result.research.retrieval.semantic_candidates}</p><p>{result.research.retrieval.degraded ? 'Semantic retrieval was unavailable; available keyword evidence was used.' : 'Candidate counts describe retrieval, not confidence probabilities.'}</p></section>}
          <section className="analysis-stage">
            <h3>Research findings</h3>
            {result.research?.records.length ? (
              result.research.records.map((row) => (
                <article key={row.cve_id}>
                  <button
                    className="cve-link"
                    onClick={() => setSelected(row.cve_id)}
                  >
                    {row.cve_id}
                  </button>
                  <p>{row.description}</p>
                  <ReferenceLinks references={row.references} />
                </article>
              ))
            ) : (
              <p>No research evidence available.</p>
            )}
            {result.research?.limitations.map((note, index) => (
              <p className="chat-warning" key={index}>
                {note}
              </p>
            ))}
          </section>
          <section className="analysis-stage">
            <h3>Risk analysis</h3>
            {result.risk?.findings.map((row) => (
              <article key={row.cve_id}>
                <h4>
                  {row.cve_id}{" "}
                  <SeverityBadge severity={row.published_severity} />
                </h4>
                <p>
                  <strong>Custom priority: {row.priority}</strong> · Evidence:{" "}
                  {row.evidence_completeness}
                </p>
                <p>Published CVSS: {row.cvss_score ?? "Not supplied"}</p>
                <p>{row.known_exploitation}</p>
                <p>{row.potential_impact}</p>
                {row.impact_evidence.map((quote, index) => (
                  <blockquote key={index}>{quote}</blockquote>
                ))}
                <ul>
                  {row.explanation.map((text, index) => (
                    <li key={index}>{text}</li>
                  ))}
                </ul>
                <p className="chat-warning">{row.exposure}</p>
                {row.limitations.map((note, index) => (
                  <p className="chat-warning" key={index}>
                    {note}
                  </p>
                ))}
              </article>
            ))}
            {!result.risk && <p>Risk agent did not produce a result.</p>}
          </section>
          <section className="analysis-stage">
            <h3>Remediation evidence</h3>
            {result.remediation?.findings.map((row) => (
              <article key={row.cve_id}>
                <h4>
                  {row.cve_id} · {row.status}
                </h4>
                <p>
                  {row.guidance ??
                    "No verified remediation guidance in the stored evidence."}
                </p>
                {row.guidance_source && <p>Source: {row.guidance_source}</p>}
                <p>
                  Explicit documented fixed versions:{" "}
                  {row.fixed_versions.join(", ") || "Not supplied"}
                </p>
                <p>{row.verification}</p>
                <ReferenceLinks references={row.references} />
                {row.limitations.map((note, index) => (
                  <p className="chat-warning" key={index}>
                    {note}
                  </p>
                ))}
              </article>
            ))}
            {!result.remediation && (
              <p>Remediation agent did not produce a result.</p>
            )}
          </section>
        </div>
      )}
      {selected && (
        <VulnerabilityDetail id={selected} onClose={() => setSelected(null)} />
      )}
    </section>
  );
}
