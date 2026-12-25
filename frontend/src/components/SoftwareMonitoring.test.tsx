import {
  fireEvent,
  render,
  screen,
  waitFor,
  cleanup,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { SoftwareMonitoring } from "./SoftwareMonitoring";
import { platformRequest } from "../platformApi";
vi.mock("../platformApi", () => ({ platformRequest: vi.fn() }));
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});
it("renders honest empty states and adds user inventory", async () => {
  vi.mocked(platformRequest).mockImplementation(async (path) =>
    path === "/api/software"
      ? []
      : path === "/api/alerts"
        ? { items: [] }
        : path === "/api/monitoring/status"
          ? {
              preferences: { enabled: false },
              heartbeat_at: null,
              last_success_at: null,
              scheduler: "Separate process",
            }
          : path === "/api/monitoring/history"
            ? { sources: [] }
            : {},
  );
  render(<SoftwareMonitoring />);
  await screen.findByText("No software monitored yet.");
  expect(screen.getByText(/No match does not establish/)).toBeTruthy();
  fireEvent.change(screen.getByLabelText("name"), {
    target: { value: "My software" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Add software" }));
  await waitFor(() =>
    expect(platformRequest).toHaveBeenCalledWith(
      "/api/software",
      expect.objectContaining({
        method: "POST",
        body: expect.stringContaining("My software"),
      }),
    ),
  );
});
it("shows errors without fabricated matches", async () => {
  vi.mocked(platformRequest).mockRejectedValue(
    new Error("Database unavailable"),
  );
  render(<SoftwareMonitoring />);
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(screen.queryByText("confirmed")).toBeNull();
});

it("edits inventory, loads evidence-backed matches and changes alert read state", async () => {
  vi.mocked(platformRequest).mockImplementation(async (path) =>
    path === "/api/software"
      ? [
          {
            id: "asset-id",
            name: "Declared software",
            vendor: "vendor",
            product: "product",
            installed_version: "1.0",
            cpe23: null,
          },
        ]
      : path === "/api/alerts"
        ? {
            items: [
              {
                id: "alert-id",
                cve_id: "CVE-2025-10001",
                software_name: "Declared software",
                summary: "Structured constraint match",
                confidence: "confirmed",
                is_read: false,
                created_at: "2026-01-01T00:00:00Z",
                source_references: [],
              },
            ],
          }
        : path === "/api/monitoring/status"
          ? {
              preferences: { enabled: false },
              heartbeat_at: null,
              last_success_at: null,
              scheduler: "Separate process",
            }
          : path === "/api/monitoring/history"
            ? { sources: [] }
            : path === "/api/software/asset-id/matches"
              ? {
                  items: [
                    {
                      cve_id: "CVE-2025-10001",
                      status: "confirmed",
                      reason: "Declared version satisfies a documented range.",
                    },
                  ],
                }
              : {},
  );
  render(<SoftwareMonitoring />);
  await screen.findByText("Declared software");
  fireEvent.click(screen.getByRole("button", { name: "Edit" }));
  fireEvent.change(screen.getByLabelText("installed version"), {
    target: { value: "1.1" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
  await waitFor(() =>
    expect(platformRequest).toHaveBeenCalledWith(
      "/api/software/asset-id",
      expect.objectContaining({
        method: "PUT",
        body: expect.stringContaining("1.1"),
      }),
    ),
  );
  fireEvent.click(screen.getByRole("button", { name: "View matches" }));
  await screen.findByText(/Declared version satisfies/);
  fireEvent.click(
    screen.getByRole("button", { name: "Mark read" }),
  );
  await waitFor(() =>
    expect(platformRequest).toHaveBeenCalledWith(
      "/api/alerts/alert-id",
      expect.objectContaining({
        method: "PATCH",
        body: JSON.stringify({ is_read: true }),
      }),
    ),
  );
});

it("deletes the selected inventory record", async () => {
  vi.mocked(platformRequest).mockImplementation(async (path) =>
    path === "/api/software"
      ? [
          {
            id: "delete-id",
            name: "Disposable test fixture",
            vendor: null,
            product: null,
            installed_version: null,
            cpe23: null,
          },
        ]
      : path === "/api/alerts"
        ? { items: [] }
        : path === "/api/monitoring/status"
          ? {
              preferences: { enabled: false },
              heartbeat_at: null,
              last_success_at: null,
              scheduler: "Separate process",
            }
          : path === "/api/monitoring/history"
            ? { sources: [] }
            : {},
  );
  render(<SoftwareMonitoring />);
  await screen.findByText("Disposable test fixture");
  fireEvent.click(screen.getByRole("button", { name: "Delete" }));
  await waitFor(() =>
    expect(platformRequest).toHaveBeenCalledWith("/api/software/delete-id", {
      method: "DELETE",
    }),
  );
});
