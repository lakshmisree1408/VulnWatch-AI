import {DemoNotice} from "./DemoNotice";
import { createContext, useContext, useEffect, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { authRequest, loadSession, setCsrfToken } from "../http";
type User = { id: string; username: string; is_admin: boolean };
type Auth = {
  user: User;
  logout: () => Promise<void>;
  revoke: () => Promise<void>;
};
const AuthContext = createContext<Auth | null>(null);
export function AccountControls() {
  const auth = useContext(AuthContext);
  const [error, setError] = useState("");
  if (!auth) return null;
  async function act(action: () => Promise<void>) {
    setError("");
    try {
      await action();
    } catch (f) {
      setError(f instanceof Error ? f.message : "Request failed.");
    }
  }
  return (
    <div className="account-controls">
      <span>
        Signed in as <strong>{auth.user.username}</strong>
        {auth.user.is_admin ? " · Administrator" : ""}
      </span>
      <button className="button" onClick={() => void act(auth.revoke)}>
        Sign out all sessions
      </button>
      <button className="button" onClick={() => void act(auth.logout)}>
        Sign out
      </button>
      {error && <span role="alert">{error}</span>}
    </div>
  );
}
export function AuthGate({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null),
    [loading, setLoading] = useState(true),
    [mode, setMode] = useState<"login" | "register">("login"),
    [username, setUsername] = useState(""),
    [password, setPassword] = useState(""),
    [confirmation, setConfirmation] = useState(""),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false),
    [ready, setReady] = useState(false);
  async function bootstrap() {
    setLoading(true);
    try {
      const data = await loadSession();
      if (!data) throw new Error("Session initialization failed.");
      setCsrfToken(data.csrf_token);
      setUser(data.user);
      setReady(true);
    } catch (f) {
      setError(
        f instanceof Error ? f.message : "Unable to establish a session.",
      );
      setReady(false);
    } finally {
      setLoading(false);
    }
  }
  useEffect(() => {
    let alive = true;
    const expired = () => {
      if (!alive) return;
      setUser(null);
      setMode("login");
      setPassword("");
      setConfirmation("");
      setError("Your session expired. Please sign in again.");
      void bootstrap();
    };
    window.addEventListener("vulnwatch:session-expired", expired);
    void Promise.resolve().then(bootstrap);
    return () => {
      alive = false;
      window.removeEventListener("vulnwatch:session-expired", expired);
    };
  }, []);
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy || !ready) return;
    if (mode === "register" && password !== confirmation) {
      setError("Passwords do not match.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const data = await authRequest(mode, { username, password });
      if (!data) throw new Error("Authentication returned no session.");
      setCsrfToken(data.csrf_token);
      setUser(data.user);
      setPassword("");
      setConfirmation("");
    } catch (f) {
      setError(f instanceof Error ? f.message : "Authentication failed.");
    } finally {
      setBusy(false);
    }
  }
  async function leave(path: string) {
    await authRequest(path, {});
    setUser(null);
    setMode("login");
    setUsername("");
    setPassword("");
    setConfirmation("");
    setError("");
    setCsrfToken(null);
    await bootstrap();
  }
  if (loading)
    return (
      <main className="auth-shell">
        <p role="status">Establishing a secure session…</p>
      </main>
    );
  if (user)
    return (
      <AuthContext.Provider
        value={{
          user,
          logout: () => leave("logout"),
          revoke: () => leave("revoke-all"),
        }}
      >
        {children}
      </AuthContext.Provider>
    );
  return (
    <main className="auth-shell">
      <section className="auth-card">
        <DemoNotice/>
        <span className="pill">VULNWATCH AI</span>
        <h1>{mode === "login" ? "Welcome back" : "Create your account"}</h1>
        <p>
          Secure access to your vulnerability intelligence workspace. No LLM
          account required.
        </p>
        {error && (
          <p role="alert" className="error-detail">
            {error}
          </p>
        )}
        {!ready ? (
          <button className="button primary" onClick={() => void bootstrap()}>
            Retry connection
          </button>
        ) : (
          <form onSubmit={submit}>
            <label htmlFor="auth-username">Username</label>
            <input
              id="auth-username"
              autoComplete="username"
              required
              minLength={3}
              maxLength={50}
              pattern="[a-zA-Z0-9_][a-zA-Z0-9_.\-]{2,49}"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
            <small>
              3–50 letters, numbers, periods, underscores or hyphens.
            </small>
            <label htmlFor="auth-password">Password</label>
            <input
              id="auth-password"
              type="password"
              autoComplete={
                mode === "login" ? "current-password" : "new-password"
              }
              required
              minLength={12}
              maxLength={128}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
            <small>Use a unique password of 12–128 characters.</small>
            {mode === "register" && (
              <>
                <label htmlFor="auth-confirmation">Confirm password</label>
                <input
                  id="auth-confirmation"
                  type="password"
                  autoComplete="new-password"
                  required
                  minLength={12}
                  maxLength={128}
                  value={confirmation}
                  onChange={(e) => setConfirmation(e.target.value)}
                />
              </>
            )}
            <button className="button primary" disabled={busy}>
              {busy
                ? "Please wait…"
                : mode === "login"
                  ? "Sign in"
                  : "Register"}
            </button>
          </form>
        )}
        <button
          className="auth-switch"
          disabled={busy}
          onClick={() => {
            setMode(mode === "login" ? "register" : "login");
            setError("");
            setPassword("");
            setConfirmation("");
          }}
        >
          {mode === "login"
            ? "Create an account"
            : "Already registered? Sign in"}
        </button>
        <p className="settings-note">
          Use the same hostname for the frontend and API (recommended:
          127.0.0.1). Session cookies require this local setup.
        </p>
      </section>
    </main>
  );
}
