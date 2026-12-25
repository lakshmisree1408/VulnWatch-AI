import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { AuthGate, AccountControls } from "./AuthGate";
import { authRequest, setCsrfToken } from "../http";
vi.mock("../http", () => ({
  authRequest: vi.fn(),
  loadSession: () => authRequest("session"),
  setCsrfToken: vi.fn(),
}));
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});
const anonymous = {
  user: null,
  csrf_token: "test-csrf",
  expires_at: "2099-01-01",
};
const authenticated = {
  user: { id: "u1", username: "alice", is_admin: false },
  csrf_token: "rotated-csrf",
  expires_at: "2099-01-01",
};
it("protects the app and submits login before rendering protected content", async () => {
  vi.mocked(authRequest)
    .mockResolvedValueOnce(anonymous)
    .mockResolvedValueOnce(authenticated);
  render(
    <AuthGate>
      <p>Private dashboard</p>
    </AuthGate>,
  );
  expect(screen.queryByText("Private dashboard")).toBeNull();
  await screen.findByLabelText("Username");
  fireEvent.change(screen.getByLabelText("Username"), {
    target: { value: "alice" },
  });
  fireEvent.change(screen.getByLabelText("Password", { exact: true }), {
    target: { value: "test-only-long-password" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
  await screen.findByText("Private dashboard");
  expect(authRequest).toHaveBeenCalledWith("login", {
    username: "alice",
    password: "test-only-long-password",
  });
  expect(setCsrfToken).toHaveBeenCalledWith("rotated-csrf");
});
it("validates registration confirmation without sending credentials", async () => {
  vi.mocked(authRequest).mockResolvedValue(anonymous);
  render(<AuthGate>Private</AuthGate>);
  fireEvent.click(
    await screen.findByRole("button", { name: "Create an account" }),
  );
  fireEvent.change(screen.getByLabelText("Username"), {
    target: { value: "alice" },
  });
  fireEvent.change(screen.getByLabelText("Password", { exact: true }), {
    target: { value: "test-only-long-password" },
  });
  fireEvent.change(screen.getByLabelText("Confirm password"), {
    target: { value: "different-long-password" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Register" }));
  expect((await screen.findByRole("alert")).textContent).toContain(
    "do not match",
  );
  expect(authRequest).toHaveBeenCalledTimes(1);
});
it("handles expiration and logout without keeping protected content visible", async () => {
  vi.mocked(authRequest)
    .mockResolvedValueOnce(authenticated)
    .mockResolvedValueOnce(null)
    .mockResolvedValue(anonymous);
  render(
    <AuthGate>
      <AccountControls />
      <p>Private dashboard</p>
    </AuthGate>,
  );
  await screen.findByText("Private dashboard");
  fireEvent.click(screen.getByRole("button", { name: "Sign out" }));
  await screen.findByRole("button", { name: "Sign in" });
  expect(screen.queryByText("Private dashboard")).toBeNull();
});
it("announces bootstrap failures and offers retry", async () => {
  vi.mocked(authRequest)
    .mockRejectedValueOnce(new Error("Database unavailable"))
    .mockResolvedValue(anonymous);
  render(<AuthGate>Private</AuthGate>);
  expect((await screen.findByRole("alert")).textContent).toContain(
    "Database unavailable",
  );
  fireEvent.click(screen.getByRole("button", { name: "Retry connection" }));
  await screen.findByLabelText("Username");
});

it("returns to login on an expired-session event", async () => {
  vi.mocked(authRequest)
    .mockResolvedValueOnce(authenticated)
    .mockResolvedValue(anonymous);
  render(
    <AuthGate>
      <p>Private dashboard</p>
    </AuthGate>,
  );
  await screen.findByText("Private dashboard");
  fireEvent(window, new Event("vulnwatch:session-expired"));
  await screen.findByRole("button", { name: "Sign in" });
  expect(screen.queryByText("Private dashboard")).toBeNull();
  expect(screen.getByRole("alert").textContent).toContain("expired");
});

it("returns to sign-in mode when a newly registered user signs out", async () => {
  vi.mocked(authRequest)
    .mockResolvedValueOnce(anonymous)
    .mockResolvedValueOnce(authenticated)
    .mockResolvedValueOnce(null)
    .mockResolvedValue(anonymous);
  render(
    <AuthGate>
      <AccountControls />
      <p>Private</p>
    </AuthGate>,
  );
  fireEvent.click(
    await screen.findByRole("button", { name: "Create an account" }),
  );
  fireEvent.change(screen.getByLabelText("Username"), {
    target: { value: "alice" },
  });
  for (const name of ["Password", "Confirm password"])
    fireEvent.change(screen.getByLabelText(name, { exact: true }), {
      target: { value: "test-only-long-password" },
    });
  fireEvent.click(screen.getByRole("button", { name: "Register" }));
  await screen.findByText("Private");
  fireEvent.click(screen.getByRole("button", { name: "Sign out" }));
  await screen.findByRole("button", { name: "Sign in" });
  expect(screen.queryByRole("button", { name: "Register" })).toBeNull();
});
