import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { loadStats } from "../api";
import { IntelligenceOverview } from "./IntelligenceOverview";
vi.mock("../api", () => ({ loadStats: vi.fn() }));

// Explicit API fixtures; these values are never used by the production dashboard.
const stats = {
  total: 0, kev_count: 0, kev_catalog_count: 1768,
  severity_distribution: { CRITICAL: 0, UNKNOWN: 0 }, recent: [],
  sources: {
    nvd: { last_success_at: null, watermark: null, latest_status: null, latest_error: null },
    cisa: { last_success_at: "2026-11-06T06:26:43Z", watermark: null, latest_status: "success", latest_error: null },
  },
};
afterEach(() => { cleanup(); vi.clearAllMocks(); });

it("distinguishes cached catalog size from the stored-CVE overlap and freshness", async () => {
  vi.mocked(loadStats).mockResolvedValue(stats);
  render(<IntelligenceOverview refreshToken={0} onExplore={vi.fn()} />);
  const catalog = await screen.findByRole("region", { name: "CISA KEV catalog coverage" });
  await within(catalog).findByText((1768).toLocaleString());
  expect(within(catalog).getByText("KEV matches among stored CVEs")).toBeTruthy();
  expect(within(catalog).getByText("0")).toBeTruthy();
  expect(catalog.querySelector("time")?.getAttribute("datetime")).toBe(stats.sources.cisa.last_success_at);
  expect(within(catalog).getByText(/not a live catalog check/)).toBeTruthy();
  expect(screen.getByText("Stored NVD CVEs")).toBeTruthy();
});

it("does not invent zero catalog entries when an older API omits the field", async () => {
  vi.mocked(loadStats).mockResolvedValue({ ...stats, kev_catalog_count: undefined });
  render(<IntelligenceOverview refreshToken={0} onExplore={vi.fn()} />);
  await screen.findByText("No vulnerabilities stored yet");
  const catalog = screen.getByRole("region", { name: "CISA KEV catalog coverage" });
  expect(within(catalog).getByText("Unavailable")).toBeTruthy();
});

it("renders a known empty cache as zero and missing synchronization as unrecorded", async () => {
  vi.mocked(loadStats).mockResolvedValue({ ...stats, kev_catalog_count: 0, sources: { ...stats.sources, cisa: { ...stats.sources.cisa, last_success_at: null } } });
  render(<IntelligenceOverview refreshToken={0} onExplore={vi.fn()} />);
  await screen.findByText("No vulnerabilities stored yet");
  const catalog = screen.getByRole("region", { name: "CISA KEV catalog coverage" });
  expect(within(catalog).getAllByText("0")).toHaveLength(2);
  expect(within(catalog).getByText("Not recorded")).toBeTruthy();
});

it("reports a load failure without fabricated catalog counts", async () => {
  vi.mocked(loadStats).mockRejectedValue(new Error("Database unavailable"));
  render(<IntelligenceOverview refreshToken={0} onExplore={vi.fn()} />);
  expect(await screen.findByRole("alert")).toBeTruthy();
  const catalog = screen.getByRole("region", { name: "CISA KEV catalog coverage" });
  expect(within(catalog).queryByText("0")).toBeNull();
  expect(within(catalog).getAllByText("Unavailable")).toHaveLength(3);
});
