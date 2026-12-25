import { useCallback, useEffect, useRef, useState } from "react";
import { fetchHealth } from "../api";
import type { Health } from "../api";

export type Connection = {
  state: "checking" | "online" | "offline";
  data?: Health;
  checkedAt?: Date;
  error?: string;
};
export function useHealth() {
  const [connection, setConnection] = useState<Connection>({
    state: "checking",
  });
  const [attempt, setAttempt] = useState(0);
  const active = useRef<AbortController | null>(null);
  const refresh = useCallback(() => {
    active.current?.abort();
    setAttempt((n) => n + 1);
  }, []);
  useEffect(() => {
    const lifetime = new AbortController();
    async function check() {
      active.current?.abort();
      const controller = new AbortController();
      active.current = controller;
      setConnection((previous) => ({
        ...previous,
        state: "checking",
        error: undefined,
      }));
      const timeout = window.setTimeout(() => controller.abort(), 5000);
      try {
        const data = await fetchHealth(controller.signal);
        if (!lifetime.signal.aborted)
          setConnection({ state: "online", data, checkedAt: new Date() });
      } catch (error) {
        if (!lifetime.signal.aborted)
          setConnection({
            state: "offline",
            checkedAt: new Date(),
            error: controller.signal.aborted
              ? "Connection timed out. Check that the backend is running."
              : error instanceof Error
                ? error.message
                : "Unable to reach the backend.",
          });
      } finally {
        window.clearTimeout(timeout);
      }
    }
    void check();
    const interval = window.setInterval(() => void check(), 30000);
    return () => {
      lifetime.abort();
      window.clearInterval(interval);
      active.current?.abort();
    };
  }, [attempt]);
  return { connection, refresh };
}
