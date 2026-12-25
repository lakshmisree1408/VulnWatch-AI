import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { Reports, MonitoringOverview } from "./Reports";
import { PlatformSettings } from "./PlatformSettings";
import { platformRequest } from "../platformApi";
vi.mock("../platformApi", () => ({
  platformRequest: vi.fn(),
  safeExternalUrl: (value: string) => value,
}));
const report = {
  generated_at: "2026-01-01T00:00:00Z",
  total_vulnerabilities: 0,
  severity_distribution: {},
  known_exploited_stored: 0,
  unread_alerts: 0,
  software: [],
  match_total: 0,
  details_truncated: false,
  freshness: [],
  limitations: ["Local subset only"],
  vulnerabilities: [],
};
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
});
it("explains that empty monitoring coverage is account-scoped and not proof of safety", async () => {
  vi.mocked(platformRequest).mockImplementation(async (path) =>
    path === "/api/reports/summary" ? report : { preferences: { enabled: false }, heartbeat_at: null },
  );
  render(<MonitoringOverview />);
  await screen.findByText(/0 software records in your inventory/);
  expect(screen.getByText(/These counts cover your account only/)).toBeTruthy();
  expect(screen.getByText(/zero matches or alerts does not establish/)).toBeTruthy();
});
it("renders empty reports and export controls", async () => {
  vi.mocked(platformRequest).mockResolvedValue(report);
  render(<Reports />);
  await screen.findByText("No stored vulnerability evidence available.");
  expect(screen.getByRole("button", { name: "Download PDF" })).toBeTruthy();
  expect(screen.getByText("Local subset only")).toBeTruthy();
});
it("shows export errors", async () => {
  vi.mocked(platformRequest).mockResolvedValue(report);
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: false, status: 503 }));
  render(<Reports />);
  fireEvent.click(await screen.findByRole("button", { name: "Download CSV" }));
  expect((await screen.findByRole("alert")).textContent).toContain("503");
});
it("separates read-only service state from editable monitoring preferences", async () => {
  vi.mocked(platformRequest).mockImplementation(async (path) =>
    path === "/api/settings/status"
      ? {
          database: "connected",
          vector: { status: "available", count: 39, collection: "local" },
          index_progress: { status: "success" },
          llm: {
            provider: "openai",
            model: "configured-model",
            credential_configured: false,
            note: "Not live verified",
          },
        }
      : {
          can_edit: true,
          preferences: {
            enabled: false,
            interval_seconds: 3600,
            sync_window_hours: 1,
            index_after_sync: false,
          },
        },
  );
  render(<PlatformSettings />);
  await screen.findByText("Service status · read only");
  expect(screen.getByText(/Credential configured: no/)).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Interval (seconds)"), {
    target: { value: "7200" },
  });
  fireEvent.click(
    screen.getByRole("button", { name: "Save monitoring preferences" }),
  );
  await waitFor(() =>
    expect(platformRequest).toHaveBeenCalledWith(
      "/api/monitoring/preferences",
      expect.objectContaining({
        method: "PATCH",
        body: expect.stringContaining("7200"),
      }),
    ),
  );
  expect(await screen.findByRole("status")).toBeTruthy();
});
it("overview shows observed empty local state", async () => {
  vi.mocked(platformRequest).mockImplementation(async (path) =>
    path === "/api/reports/summary"
      ? report
      : { can_edit: true, preferences: { enabled: false }, heartbeat_at: null },
  );
  render(<MonitoringOverview />);
  await screen.findByText("No stored CVEs available.");
  expect(screen.getByText(/heartbeat: Not observed/)).toBeTruthy();
});

it("retries failed report loading without fabricating data", async () => {
  vi.mocked(platformRequest)
    .mockRejectedValueOnce(new Error("Database unavailable"))
    .mockResolvedValue(report);
  render(<Reports />);
  fireEvent.click(
    await screen.findByRole("button", { name: "Retry report data" }),
  );
  await screen.findByText("No stored vulnerability evidence available.");
  expect(platformRequest).toHaveBeenCalledTimes(2);
});
it("retries unavailable settings", async () => {
  vi.mocked(platformRequest).mockRejectedValue(new Error("Temporary failure"));
  render(<PlatformSettings />);
  const retry = await screen.findByRole("button", { name: "Retry settings" });
  vi.mocked(platformRequest).mockImplementation(async (path) =>
    path === "/api/settings/status"
      ? {
          database: "connected",
          vector: { status: "available", count: 0, collection: "fixture" },
          index_progress: {},
          llm: {
            provider: "disabled",
            model: "unverified",
            credential_configured: false,
            note: "No live request",
          },
        }
      : {
          preferences: {
            enabled: false,
            interval_seconds: 3600,
            sync_window_hours: 1,
            index_after_sync: false,
          },
          can_edit: false,
        },
  );
  fireEvent.click(retry);
  await screen.findByText("Service status · read only");
  expect(
    screen.getByText(/Shared monitoring preferences are read only/),
  ).toBeTruthy();
});
