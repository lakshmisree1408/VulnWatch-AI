import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { ReferenceLinks } from "./ReferenceLinks";
import { VulnerabilityDetail } from "./VulnerabilityDetail";
import { platformRequest } from "../platformApi";
type Software = {
  id: string;
  name: string;
  vendor: string | null;
  product: string | null;
  installed_version: string | null;
  cpe23: string | null;
};
type Match = { cve_id: string; status: string; reason: string };
type Alert = {
  source_references: { url: string; title: string }[];
  id: string;
  software_name: string;
  cve_id: string;
  summary: string;
  is_read: boolean;
  confidence: string;
  created_at: string;
};
type Status = {
  preferences: {
    enabled: boolean;
    interval_seconds: number;
    sync_window_hours: number;
    index_after_sync: boolean;
  };
  heartbeat_at: string | null;
  last_success_at: string | null;
  scheduler: string;
};
const blank = {
  name: "",
  vendor: "",
  product: "",
  installed_version: "",
  cpe23: "",
};
export function SoftwareMonitoring() {
  const [selected, setSelected] = useState<string | null>(null);
  const [items, setItems] = useState<Software[]>([]),
    [alerts, setAlerts] = useState<Alert[]>([]),
    [status, setStatus] = useState<Status | null>(null),
    [form, setForm] = useState(blank),
    [edit, setEdit] = useState<string | null>(null),
    [matches, setMatches] = useState<Match[] | null>(null),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false),
    [history, setHistory] = useState<string[]>([]);
  async function load() {
    const [inventory, events, state, runs] = await Promise.all([
      platformRequest<Software[]>("/api/software"),
      platformRequest<{ items: Alert[] }>("/api/alerts"),
      platformRequest<Status>("/api/monitoring/status"),
      platformRequest<{
        sources: { source: string; status: string; started_at: string }[];
      }>("/api/monitoring/history"),
    ]);
    setItems(inventory);
    setAlerts(events.items);
    setStatus(state);
    setHistory(
      runs.sources.map(
        (run) =>
          `${run.source}: ${run.status} · ${new Date(run.started_at).toLocaleString()}`,
      ),
    );
  }
  useEffect(() => {
    void Promise.resolve()
      .then(load)
      .catch((f) => setError(String(f)));
  }, []);
  async function action(work: () => Promise<void>) {
    setBusy(true);
    setError("");
    try {
      await work();
      await load();
    } catch (f) {
      setError(f instanceof Error ? f.message : "Request failed.");
    } finally {
      setBusy(false);
    }
  }
  function save(event: FormEvent) {
    event.preventDefault();
    void action(async () => {
      await platformRequest(`/api/software${edit ? `/${edit}` : ""}`, {
        method: edit ? "PUT" : "POST",
        body: JSON.stringify(
          Object.fromEntries(
            Object.entries(form).map(([key, value]) => [
              key,
              value.trim() || null,
            ]),
          ),
        ),
      });
      setForm(blank);
      setEdit(null);
      setMatches(null);
    });
  }
  return (
    <section className="panel">
      <div className="panel-heading">
        <div>
          <h2>Software Monitoring</h2>
          <p>User-declared inventory · evidence-based matches · local alerts</p>
        </div>
      </div>
      {error && (
        <p role="alert" className="data-message error">
          {error}
          <button
            className="button"
            disabled={busy}
            onClick={() => void action(async () => {})}
          >
            Retry monitoring data
          </button>
        </p>
      )}
      {busy && <p role="status">Saving or reconciling stored evidence…</p>}
      {!status && !error && (
        <p role="status">Loading inventory and monitoring evidence…</p>
      )}
      <p className="data-message">
        No match does not establish that software is unaffected. Environmental
        exposure remains unknown. Supply exact NVD vendor/product identifiers or
        a complete CPE 2.3 identity.
      </p>
      <form className="analysis-form" onSubmit={save}>
        <h3>{edit ? "Edit software" : "Add software"}</h3>
        {Object.entries(form).map(([key, value]) => (
          <label key={key}>
            {key.replaceAll("_", " ")}
            <input
              required={key === "name"}
              maxLength={
                key === "cpe23" ? 512 : key === "installed_version" ? 100 : 120
              }
              value={value}
              onChange={(e) => setForm({ ...form, [key]: e.target.value })}
            />
          </label>
        ))}
        <button className="button primary" disabled={busy}>
          {edit ? "Save changes" : "Add software"}
        </button>
        {edit && (
          <button
            type="button"
            className="button"
            onClick={() => {
              setEdit(null);
              setForm(blank);
            }}
          >
            Cancel edit
          </button>
        )}
      </form>
      <div className="analysis-results">
        <h3>Inventory</h3>
        {!items.length && status && <p>No software monitored yet.</p>}
        {items.length > 0 && (
          <div
            className="table-scroll"
            tabIndex={0}
            role="region"
            aria-label="Software inventory table, scroll for all columns"
          >
            <table className="inventory-table">
              <thead>
                <tr>
                  <th scope="col">Software</th>
                  <th scope="col">Declared identity & version</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id}>
                    <td>
                      <strong>{item.name}</strong>
                    </td>
                    <td>
                      {item.vendor ?? "Vendor unknown"} /{" "}
                      {item.product ?? "Product unknown"} ·{" "}
                      {item.installed_version ?? "Version unknown"}
                    </td>
                    <td>
                      <button
                        className="button"
                        disabled={busy}
                        onClick={() => {
                          setEdit(item.id);
                          setForm({
                            name: item.name,
                            vendor: item.vendor ?? "",
                            product: item.product ?? "",
                            installed_version: item.installed_version ?? "",
                            cpe23: item.cpe23 ?? "",
                          });
                        }}
                      >
                        Edit
                      </button>
                      <button
                        className="button"
                        disabled={busy}
                        onClick={() =>
                          void action(async () => {
                            await platformRequest(`/api/software/${item.id}`, {
                              method: "DELETE",
                            });
                            setMatches(null);
                          })
                        }
                      >
                        Delete
                      </button>
                      <button
                        className="button"
                        onClick={() =>
                          void action(async () =>
                            setMatches(
                              (
                                await platformRequest<{ items: Match[] }>(
                                  `/api/software/${item.id}/matches`,
                                )
                              ).items,
                            ),
                          )
                        }
                      >
                        View matches
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {matches && (
          <section>
            <h3>Stored matches</h3>
            {!matches.length && <p>No evidence-backed matches found.</p>}
            {matches.map((item) => (
              <p key={item.cve_id}>
                <strong>
                  <button
                    className="cve-link"
                    onClick={() => setSelected(item.cve_id)}
                  >
                    {item.cve_id}
                  </button>{" "}
                  · {item.status}
                </strong>{" "}
                — {item.reason}
              </p>
            ))}
          </section>
        )}
        <h3>Alerts</h3>
        {!alerts.length && status && <p>No local alerts.</p>}
        {alerts.map((item) => (
          <article className="analysis-stage" key={item.id}>
            <strong>
              <button
                className="cve-link"
                onClick={() => setSelected(item.cve_id)}
              >
                {item.cve_id}
              </button>{" "}
              · {item.software_name} · {item.confidence}
            </strong>
            <p>{item.summary}</p>
            <ReferenceLinks
              references={(item.source_references ?? []).map((ref) => ({
                ...ref,
                cve_id: item.cve_id,
              }))}
            />
            <time>{new Date(item.created_at).toLocaleString()}</time>
            <button
              className="button"
              onClick={() =>
                void action(async () => {
                  await platformRequest(`/api/alerts/${item.id}`, {
                    method: "PATCH",
                    body: JSON.stringify({ is_read: !item.is_read }),
                  });
                })
              }
            >
              {item.is_read ? "Mark unread" : "Mark read"}
            </button>
          </article>
        ))}
        <h3>Synchronization</h3>
        {status && (
          <>
            <p>
              Scheduled collection:{" "}
              {status.preferences.enabled
                ? "enabled in configuration"
                : "disabled"}
              . Last worker heartbeat: {status.heartbeat_at ?? "Not observed"}.
              Last successful cycle: {status.last_success_at ?? "None"}.
            </p>
            <p>{status.scheduler}</p>
          </>
        )}
        <button
          className="button"
          disabled={busy}
          onClick={() =>
            void action(async () => {
              await platformRequest("/api/monitoring/refresh", {
                method: "POST",
              });
            })
          }
        >
          Reconcile local matches
        </button>
        {history.slice(0, 5).map((run, index) => (
          <p key={index}>{run}</p>
        ))}
      </div>
      {selected && (
        <VulnerabilityDetail id={selected} onClose={() => setSelected(null)} />
      )}
    </section>
  );
}
