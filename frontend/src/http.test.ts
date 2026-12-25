import { afterEach, expect, it, vi } from "vitest";
import { apiFetch, authRequest, notifyExpired, setCsrfToken } from "./http";
afterEach(() => {
  vi.unstubAllGlobals();
  setCsrfToken(null);
});
it("sends cookie credentials and CSRF in mutation headers", async () => {
  const request = vi.fn().mockResolvedValue({ status: 200 });
  vi.stubGlobal("fetch", request);
  setCsrfToken("test-only-csrf");
  await apiFetch("http://127.0.0.1:8000/api/software", { method: "POST" });
  const options = request.mock.calls[0][1];
  expect(options.credentials).toBe("include");
  expect(options.headers.get("X-CSRF-Token")).toBe("test-only-csrf");
});
it("deduplicates expiration notifications and clears tokens", async () => {
  const expired = vi.fn();
  window.addEventListener("vulnwatch:session-expired", expired);
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ status: 401 }));
  setCsrfToken("test-only");
  await apiFetch("/api/software");
  notifyExpired();
  expect(expired).toHaveBeenCalledTimes(1);
  window.removeEventListener("vulnwatch:session-expired", expired);
});
it("sanitizes transport failures and malformed responses", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn().mockRejectedValue(new Error("sensitive transport text")),
  );
  await expect(apiFetch("/api/software")).rejects.toThrow(
    "Cannot reach the API",
  );
  vi.stubGlobal(
    "fetch",
    vi
      .fn()
      .mockResolvedValue({
        ok: true,
        status: 200,
        json: () => Promise.reject(new Error("raw HTML")),
      }),
  );
  await expect(authRequest("session")).rejects.toThrow("unreadable response");
});
it("rejects malformed successful authentication payloads", async () => {
  vi.stubGlobal(
    "fetch",
    vi
      .fn()
      .mockResolvedValue({
        ok: true,
        status: 200,
        json: () => Promise.resolve({ user: { username: "bad" } }),
      }),
  );
  await expect(authRequest("session")).rejects.toThrow(
    "Unexpected session response",
  );
});
