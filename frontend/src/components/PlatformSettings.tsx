import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { platformRequest } from "../platformApi";
type Preferences = {
  enabled: boolean;
  interval_seconds: number;
  sync_window_hours: number;
  index_after_sync: boolean;
};
type Services = {
  database: string;
  vector: { status: string; count: number | null; collection: string };
  index_progress: { status?: string; last_success_at?: string };
  llm: {
    provider: string;
    model: string;
    credential_configured: boolean;
    note: string;
  };
};
export function PlatformSettings() {
  const [retry, setRetry] = useState(0);
  const [canEdit, setCanEdit] = useState(false);
  const [services, setServices] = useState<Services | null>(null),
    [preferences, setPreferences] = useState<Preferences | null>(null),
    [error, setError] = useState(""),
    [message, setMessage] = useState(""),
    [busy, setBusy] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    Promise.all([
      platformRequest<Services>("/api/settings/status", {
        signal: controller.signal,
      }),
      platformRequest<{ preferences: Preferences; can_edit?: boolean }>(
        "/api/monitoring/status",
        {
          signal: controller.signal,
        },
      ),
    ])
      .then(([state, monitor]) => {
        setServices(state);
        setPreferences(monitor.preferences);
        setCanEdit(monitor.can_edit === true);
      })
      .catch((f) => {
        if (!controller.signal.aborted) setError(f.message);
      });
    return () => controller.abort();
  }, [retry]);
  async function save(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await platformRequest("/api/monitoring/preferences", {
        method: "PATCH",
        body: JSON.stringify(preferences),
      });
      setMessage(
        "Preferences saved. A separate worker process is required; this does not start one.",
      );
    } catch (f) {
      setError(f instanceof Error ? f.message : "Save failed.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="panel">
      <div className="panel-heading">
        <div>
          <h2>Settings</h2>
          <p>
            Read-only service configuration and editable monitoring preferences
          </p>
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
              Retry settings
            </button>
          </p>
        )}
        {!services && !error && <p role="status">Loading service settings…</p>}
        {services && (
          <>
            <h3>Service status · read only</h3>
            <p>PostgreSQL: {services.database}</p>
            <p>
              Vector collection: {services.vector.collection} ·{" "}
              {services.vector.status} · {services.vector.count ?? "Unknown"}{" "}
              vectors
            </p>
            <p>
              Index: {services.index_progress.status ?? "No progress record"} ·
              last success{" "}
              {services.index_progress.last_success_at ?? "Not recorded"}
            </p>
            <p>
              LLM provider: {services.llm.provider} · configured model:{" "}
              {services.llm.model}
            </p>
            <p>
              Credential configured:{" "}
              {services.llm.credential_configured ? "yes" : "no"}.{" "}
              {services.llm.note}
            </p>
            <p>
              Environment configuration changes require a backend restart.
              Credentials are never returned by this API.
            </p>
          </>
        )}
        {preferences && canEdit && (
          <form className="analysis-form" onSubmit={save}>
            <h3>Monitoring preferences · editable</h3>
            <label>
              <input
                type="checkbox"
                checked={preferences.enabled}
                onChange={(e) =>
                  setPreferences({ ...preferences, enabled: e.target.checked })
                }
              />{" "}
              Enable scheduled collection (separate worker required)
            </label>
            <label>
              Interval (seconds)
              <input
                type="number"
                min={60}
                max={604800}
                required
                value={preferences.interval_seconds}
                onChange={(e) =>
                  setPreferences({
                    ...preferences,
                    interval_seconds: Number(e.target.value),
                  })
                }
              />
            </label>
            <label>
              Incremental window (hours)
              <input
                type="number"
                min={1}
                max={2880}
                required
                value={preferences.sync_window_hours}
                onChange={(e) =>
                  setPreferences({
                    ...preferences,
                    sync_window_hours: Number(e.target.value),
                  })
                }
              />
            </label>
            <label>
              <input
                type="checkbox"
                checked={preferences.index_after_sync}
                onChange={(e) =>
                  setPreferences({
                    ...preferences,
                    index_after_sync: e.target.checked,
                  })
                }
              />{" "}
              Index after synchronization (cached model required)
            </label>
            <button className="button primary" disabled={busy}>
              Save monitoring preferences
            </button>
          </form>
        )}
        {preferences && !canEdit && (
          <p>
            Shared monitoring preferences are read only. A local administrator
            can change them.
          </p>
        )}
        {message && <p role="status">{message}</p>}
      </div>
    </section>
  );
}
