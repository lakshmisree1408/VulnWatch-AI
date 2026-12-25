import { useCallback, useState } from "react";
import type { FormEvent } from "react";
import { Search } from "lucide-react";
import { loadSemanticSearch } from "../api";
import { useResource } from "../hooks/useResource";
import { VulnerabilityTable } from "./VulnerabilityTable";
import { VulnerabilityDetail } from "./VulnerabilityDetail";

function SemanticResults({
  query,
  refreshToken,
}: {
  query: { q: string; severity: string; kev: string; limit: string };
  refreshToken: number;
}) {
  const [retry, setRetry] = useState(0);
  const [selected, setSelected] = useState<string | null>(null);
  const loader = useCallback(
    (signal: AbortSignal) => {
      void retry;
      void refreshToken;
      const params = new URLSearchParams({ q: query.q, limit: query.limit });
      if (query.severity) params.set("severity", query.severity);
      if (query.kev) params.set("kev_only", query.kev);
      return loadSemanticSearch(params, signal);
    },
    [query, retry, refreshToken],
  );
  const result = useResource(loader);
  return (
    <>
      {result.status === "loading" ? (
        <p className="data-message" role="status">
          Searching the local vector index… The first request may initialize the
          embedding model.
        </p>
      ) : result.status === "error" ? (
        <div className="data-message error" role="alert">
          <h3>Semantic search unavailable</h3>
          <p>{result.error}</p>
          <button
            className="button secondary"
            onClick={() => setRetry((value) => value + 1)}
          >
            Retry semantic search
          </button>
        </div>
      ) : (
        <>
          <div className="semantic-note" role="status">
            {result.data.items.length} nearest results from{" "}
            {result.data.indexed_count} indexed records. Lower cosine distance
            is closer; this is not a relevance probability.
            {result.data.stale_candidates_skipped > 0 &&
              ` ${result.data.stale_candidates_skipped} stale candidates excluded; rerun indexing.`}
          </div>
          {result.data.items.length ? (
            <VulnerabilityTable
              items={result.data.items}
              onSelect={setSelected}
              relevance={Object.fromEntries(
                result.data.items.map((item) => [item.cve_id, item.distance]),
              )}
            />
          ) : (
            <div className="empty-state">
              <div className="empty-icon">
                <Search size={25} />
              </div>
              <h3>
                {result.data.indexed_count === 0
                  ? "No vulnerabilities indexed yet"
                  : "No current indexed records match"}
              </h3>
              <p>
                {result.data.indexed_count === 0
                  ? "Run python -m app.retrieval.index from the backend directory after source synchronization."
                  : "Try broader filters or run indexing to reconcile recent database changes."}
              </p>
            </div>
          )}
          <div className="semantic-note">
            Results are ranked neighbors, and may be unrelated when the indexed
            dataset has no relevant advisory. Open a CVE to inspect its source
            references.
          </div>
        </>
      )}
      {selected && (
        <VulnerabilityDetail id={selected} onClose={() => setSelected(null)} />
      )}
    </>
  );
}
export function SemanticExplorer({ refreshToken }: { refreshToken: number }) {
  const [draft, setDraft] = useState("");
  const [severity, setSeverity] = useState("");
  const [kev, setKev] = useState("");
  const [limit, setLimit] = useState("10");
  const [query, setQuery] = useState<{
    q: string;
    severity: string;
    kev: string;
    limit: string;
  } | null>(null);
  function submit(event: FormEvent) {
    event.preventDefault();
    if (draft.trim()) setQuery({ q: draft.trim(), severity, kev, limit });
  }
  return (
    <>
      <form className="explorer-filters" onSubmit={submit}>
        <div className="search-form">
          <label className="sr-only" htmlFor="semantic-query">
            Semantic query
          </label>
          <Search size={17} />
          <input
            id="semantic-query"
            value={draft}
            onChange={(event) => setDraft(event.target.value)}
            maxLength={1000}
            required
            placeholder="Describe a vulnerability or security risk…"
          />
          <button
            className="button secondary"
            disabled={!draft.trim()}
            type="submit"
          >
            Search
          </button>
        </div>
        <label>
          Severity
          <select
            value={severity}
            onChange={(event) => setSeverity(event.target.value)}
          >
            <option value="">All severities</option>
            {["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"].map(
              (value) => (
                <option key={value}>{value}</option>
              ),
            )}
          </select>
        </label>
        <label>
          KEV status
          <select value={kev} onChange={(event) => setKev(event.target.value)}>
            <option value="">All records</option>
            <option value="true">Known exploited only</option>
            <option value="false">Not in KEV</option>
          </select>
        </label>
        <label>
          Maximum results
          <select
            value={limit}
            onChange={(event) => setLimit(event.target.value)}
          >
            {["5", "10", "20", "50"].map((value) => (
              <option key={value}>{value}</option>
            ))}
          </select>
        </label>
      </form>
      {query ? (
        <SemanticResults query={query} refreshToken={refreshToken} />
      ) : (
        <div className="empty-state">
          <div className="empty-icon">
            <Search size={25} />
          </div>
          <h3>Search by meaning</h3>
          <p>
            Describe a security concern, such as “authentication bypass
            vulnerabilities”. Searches use local embeddings, with no generated
            answers.
          </p>
        </div>
      )}
    </>
  );
}
