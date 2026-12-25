import { useCallback, useState } from "react";
import {
  Activity,
  ArrowRight,
  CircleHelp,
  Database,
  Globe2,
  Radio,
  Shield,
  ShieldCheck,
} from "lucide-react";
import { loadStats } from "../api";
import { useResource } from "../hooks/useResource";
import { VulnerabilityTable } from "./VulnerabilityTable";
import { VulnerabilityDetail } from "./VulnerabilityDetail";

export function IntelligenceOverview({
  refreshToken,
  onExplore,
}: {
  refreshToken: number;
  onExplore: () => void;
}) {
  const [retry, setRetry] = useState(0);
  const loader = useCallback(
    (signal: AbortSignal) => {
      void refreshToken;
      void retry;
      return loadStats(signal);
    },
    [refreshToken, retry],
  );
  const result = useResource(loader);
  const [selected, setSelected] = useState<string | null>(null);
  const stats = result.data;
  return (
    <>
      {result.status === "error" && (
        <div className="data-message error" role="alert">
          <strong>Intelligence unavailable</strong>
          <p>{result.error}</p>
          <button className="button" onClick={() => setRetry((v) => v + 1)}>
            Retry intelligence
          </button>
          <span>
            API liveness and database readiness are separate. Refresh status to
            retry.
          </span>
        </div>
      )}
      <section
        className="metric-grid"
        aria-label="Stored vulnerability statistics"
      >
        {[
          {
            label: "Stored NVD CVEs",
            icon: Shield,
            value: stats?.total,
            detail: "Bounded local records, not all NVD advisories",
          },
          {
            label: "Stored CVEs in KEV",
            icon: Activity,
            value: stats?.kev_count,
            detail: "Overlap with the cached CISA catalog",
          },
          {
            label: "Critical in stored set",
            icon: ShieldCheck,
            value: stats?.severity_distribution.CRITICAL,
            detail: "Published critical severity in this subset",
          },
          {
            label: "Unassessed severity",
            icon: CircleHelp,
            value: stats?.severity_distribution.UNKNOWN,
            detail: "Missing published severity; not low risk",
          },
        ].map(({ label, icon: Icon, value, detail }) => (
          <article className="metric-card" key={label}>
            <div>
              <span>{label}</span>
              <Icon size={18} />
            </div>
            <strong>{value?.toLocaleString() ?? "—"}</strong>
            <p>{detail}</p>
          </article>
        ))}
      </section>
      <section className="panel kev-catalog-panel" aria-label="CISA KEV catalog coverage">
        <div className="panel-heading">
          <div>
            <h2>CISA KEV catalog coverage</h2>
            <p>Catalog cache and stored NVD records are separate datasets</p>
          </div>
        </div>
        <dl className="catalog-summary">
          <div>
            <dt>Cached KEV catalog entries</dt>
            <dd>{stats?.kev_catalog_count?.toLocaleString() ?? "Unavailable"}</dd>
          </div>
          <div>
            <dt>KEV matches among stored CVEs</dt>
            <dd>{stats?.kev_count?.toLocaleString() ?? "Unavailable"}</dd>
          </div>
          <div>
            <dt>Last successful KEV synchronization</dt>
            <dd className="catalog-date">
              {stats?.sources.cisa?.last_success_at ? (
                <time dateTime={stats.sources.cisa.last_success_at}>
                  {new Date(stats.sources.cisa.last_success_at).toLocaleString()}
                </time>
              ) : stats ? "Not recorded" : "Unavailable"}
            </dd>
          </div>
        </dl>
        <p className="catalog-explanation">
          Catalog entries may have no matching NVD record in this local subset.
          The match count is only their overlap. These are cached observations,
          not a live catalog check; zero matches does not establish safety.
        </p>
      </section>
      {stats && (
        <section
          className="panel severity-panel"
          aria-label="Severity distribution"
        >
          <div className="panel-heading">
            <div>
              <h2>Severity distribution</h2>
              <p>Bounded, non-representative subset · missing severity remains unknown</p>
            </div>
          </div>
          <div className="severity-distribution">
            {Object.entries(stats.severity_distribution).map(
              ([severity, count]) => (
                <div key={severity}>
                  <span>{severity}</span>
                  <strong>{count.toLocaleString()}</strong>
                  <meter
                    min={0}
                    max={Math.max(stats.total, 1)}
                    value={count}
                    aria-label={`${severity} vulnerabilities`}
                  />
                </div>
              ),
            )}
          </div>
        </section>
      )}
      <div className="content-grid">
        <section className="panel advisory-panel">
          <div className="panel-heading">
            <div>
              <h2>Recently published vulnerabilities</h2>
              <p>Newest publication dates in this subset, not a balanced product sample</p>
            </div>
            <span className="muted-pill">
              {stats
                ? `${stats.total} stored`
                : result.status === "loading"
                  ? "Loading"
                  : "Unavailable"}
            </span>
          </div>
          {result.status === "loading" ? (
            <p className="data-message" role="status">
              Loading stored intelligence…
            </p>
          ) : stats?.recent.length ? (
            <VulnerabilityTable items={stats.recent} onSelect={setSelected} />
          ) : stats ? (
            <div className="empty-state">
              <div className="empty-icon">
                <Database size={25} />
              </div>
              <h3>No vulnerabilities stored yet</h3>
              <p>
                Run the manual synchronization command to import a bounded
                window of real NVD records.
              </p>
              <code>python -m app.services.sync</code>
            </div>
          ) : (
            <p className="data-message">
              Database records could not be loaded.
            </p>
          )}
          <div className="panel-footer">
            <span>This is a bounded local dataset, not the entire NVD.</span>
            <button className="text-button" onClick={onExplore}>
              View explorer <ArrowRight size={14} />
            </button>
          </div>
        </section>
        <section className="panel sources-panel">
          <div className="panel-heading">
            <div>
              <h2>Intelligence sources</h2>
              <p>Last successful local synchronization, not current upstream coverage</p>
            </div>
            <Radio size={18} />
          </div>
          {[
            {
              key: "nvd",
              name: "National Vulnerability Database",
              icon: Globe2,
            },
            { key: "cisa", name: "CISA KEV Catalog", icon: ShieldCheck },
          ].map(({ key, name, icon: Icon }) => {
            const source = stats?.sources[key];
            return (
              <div className="source" key={key}>
                <div className="source-icon">
                  <Icon size={20} />
                </div>
                <div>
                  <h3>{name}</h3>
                  <p>
                    {source?.last_success_at
                      ? new Date(source.last_success_at).toLocaleString()
                      : stats
                        ? "Never synchronized"
                        : "Status unavailable"}
                  </p>
                  {source?.watermark && (
                    <p>
                      NVD updates examined through{" "}
                      {new Date(source.watermark).toLocaleString()}
                    </p>
                  )}
                  {source?.latest_error && (
                    <p className="sync-error">{source.latest_error}</p>
                  )}
                </div>
                <span className="source-planned">
                  {source?.latest_status ?? (stats ? "Not run" : "—")}
                </span>
              </div>
            );
          })}
          <div className="source-note">
            <CircleHelp size={16} />
            <p>
              Catalog size and stored-CVE matches are shown separately above.
              Absence from cached KEV is not proof that exploitation has never occurred.
            </p>
          </div>
          <div className="source-bottom">
            <span>SYNCHRONIZATION</span>
            <strong>Bounded incremental NVD windows</strong>
          </div>
        </section>
      </div>
      {selected && (
        <VulnerabilityDetail id={selected} onClose={() => setSelected(null)} />
      )}
    </>
  );
}
