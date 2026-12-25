import { apiFetch } from "../http";
import { useEffect, useState } from "react";
import { apiBaseUrl } from "../api";
import { platformRequest } from "../platformApi";
import { ReferenceLinks } from "./ReferenceLinks";
import type { Reference } from "../platformApi";
export type Report = {
  generated_at: string;
  total_vulnerabilities: number;
  severity_distribution: Record<string, number>;
  known_exploited_stored: number;
  unread_alerts: number;
  software: unknown[];
  match_total: number;
  details_truncated: boolean;
  freshness: { source: string; last_success_at: string }[];
  limitations: string[];
  vulnerabilities: {
    cve_id: string;
    risk: { priority: string; published_severity: string | null };
    remediation: { guidance: string | null };
    references: Reference[];
  }[];
};
export function Reports() {
  const [retry, setRetry] = useState(0);
  const [data, setData] = useState<Report | null>(null),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  useEffect(() => {
    const abort = new AbortController();
    platformRequest<Report>("/api/reports/summary", { signal: abort.signal })
      .then(setData)
      .catch((f) => {
        if (!abort.signal.aborted) setError(f.message);
      });
    return () => abort.abort();
  }, [retry]);
  async function download(format: "pdf" | "csv") {
    setBusy(true);
    setError("");
    try {
      const response = await apiFetch(
        `${apiBaseUrl}/api/reports/export.${format}`,
        { signal: AbortSignal.timeout(60000) },
      );
      if (!response.ok) throw new Error(`Export failed (${response.status}).`);
      const url = URL.createObjectURL(await response.blob());
      const link = document.createElement("a");
      link.href = url;
      link.download = `vulnwatch-report.${format}`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (f) {
      setError(f instanceof Error ? f.message : "Export failed.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="panel">
      <div className="panel-heading">
        <div>
          <h2>Security Reports</h2>
          <p>
            Real stored evidence · deterministic prioritization · local exports
          </p>
        </div>
      </div>
      {error && (
        <p role="alert" className="data-message error">
          {error}
          <button
            className="button"
            onClick={() => {
              setError("");
              setRetry((v) => v + 1);
            }}
          >
            Retry report data
          </button>
        </p>
      )}
      {!data && !error && <p role="status">Loading report evidence…</p>}
      {data && (
        <div className="analysis-results">
          <p>Generated: {new Date(data.generated_at).toLocaleString()}</p>
          <p>
            {data.total_vulnerabilities} stored CVEs ·{" "}
            {data.known_exploited_stored} known exploited in stored subset ·{" "}
            {data.software.length} monitored software · {data.match_total}{" "}
            matches
          </p>
          <p>
            Severity:{" "}
            {Object.entries(data.severity_distribution)
              .map(([key, value]) => `${key}: ${value}`)
              .join(" · ") || "No stored records"}
          </p>
          <button
            className="button primary"
            disabled={busy}
            onClick={() => void download("pdf")}
          >
            Download PDF
          </button>
          <button
            className="button"
            disabled={busy}
            onClick={() => void download("csv")}
          >
            Download CSV
          </button>
          {busy && <p role="status">Generating export…</p>}
          {data.freshness.map((item) => (
            <p key={item.source}>
              {item.source} last successful sync:{" "}
              {new Date(item.last_success_at).toLocaleString()}
            </p>
          ))}
          {data.limitations.map((note) => (
            <p className="chat-warning" key={note}>
              {note}
            </p>
          ))}
          {data.details_truncated && (
            <p>
              Detail records are capped; summary totals cover all stored
              records.
            </p>
          )}
          {!data.vulnerabilities.length && (
            <p>No stored vulnerability evidence available.</p>
          )}
          {data.vulnerabilities.map((row) => (
            <article className="analysis-stage" key={row.cve_id}>
              <h3>
                {row.cve_id} · {row.risk.priority} ·{" "}
                {row.risk.published_severity ?? "Unknown"}
              </h3>
              <p>
                {row.remediation.guidance ??
                  "No verified remediation guidance in stored evidence."}
              </p>
              <ReferenceLinks references={row.references} />
            </article>
          ))}
        </div>
      )}
    </section>
  );
}
export function MonitoringOverview() {
  const [retry, setRetry] = useState(0);
  const [data, setData] = useState<Report | null>(null),
    [monitor, setMonitor] = useState<{
      preferences: { enabled: boolean };
      heartbeat_at: string | null;
    } | null>(null),
    [error, setError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    Promise.all([
      platformRequest<Report>("/api/reports/summary", {
        signal: controller.signal,
      }),
      platformRequest<{
        preferences: { enabled: boolean };
        heartbeat_at: string | null;
      }>("/api/monitoring/status", { signal: controller.signal }),
    ])
      .then(([report, state]) => {
        setData(report);
        setMonitor(state);
      })
      .catch((f) => {
        if (!controller.signal.aborted) setError(f.message);
      });
    return () => controller.abort();
  }, [retry]);
  return (
    <section className="panel">
      <div className="panel-heading">
        <div>
          <h2>Monitoring & data freshness</h2>
          <p>Your declared software and local evidence · not a device scan</p>
        </div>
      </div>
      <div className="analysis-results">
        {error && (
          <p role="alert">
            {error}
            <button
              className="button"
              onClick={() => {
                setError("");
                setRetry((v) => v + 1);
              }}
            >
              Retry monitoring summary
            </button>
          </p>
        )}
        {!data && !error && <p role="status">Loading monitoring summary…</p>}
        {data && (
          <>
            <p>
              {data.software.length} software records in your inventory ·{" "}
              {data.match_total} stored matches · {data.unread_alerts} unread alerts
            </p>
            <p>
              These counts cover your account only. Matches may have unknown
              exposure; zero matches or alerts does not establish that your
              software is unaffected.
            </p>
            <p>
              Scheduled collection configured:{" "}
              {monitor?.preferences.enabled ? "enabled" : "disabled"} ·
              heartbeat: {monitor?.heartbeat_at ?? "Not observed"}
            </p>
            {data.freshness.map((item) => (
              <p key={item.source}>
                {item.source}: {new Date(item.last_success_at).toLocaleString()}{" "}
                (last successful synchronization)
              </p>
            ))}
            <h3>Highest custom priorities in stored evidence</h3>
            {data.vulnerabilities.slice(0, 3).map((row) => (
              <p key={row.cve_id}>
                {row.cve_id} · {row.risk.priority} ·{" "}
                {row.risk.published_severity ?? "Severity unavailable"}
              </p>
            ))}
            {!data.vulnerabilities.length && <p>No stored CVEs available.</p>}
            <p className="chat-warning">
              Local subset only. Source timestamps describe collection
              freshness, not complete upstream coverage.
            </p>
          </>
        )}
      </div>
    </section>
  );
}
