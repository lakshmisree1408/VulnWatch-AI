import { apiBaseUrl } from "./apiBase";
export type AuthPayload = {
  user: { id: string; username: string; is_admin: boolean } | null;
  csrf_token: string;
  expires_at: string;
};
let csrfToken: string | null = null;
export function setCsrfToken(value: string | null) {
  csrfToken = value;
}
export function notifyExpired() {
  if (csrfToken === null) return;
  setCsrfToken(null);
  window.dispatchEvent(new Event("vulnwatch:session-expired"));
}
export async function apiFetch(
  input: string,
  options: RequestInit = {},
): Promise<Response> {
  const method = (options.method ?? "GET").toUpperCase();
  const headers = new Headers(options.headers);
  if (!["GET", "HEAD", "OPTIONS"].includes(method) && csrfToken)
    headers.set("X-CSRF-Token", csrfToken);
  let response: Response;
  try {
    response = await fetch(input, {
      ...options,
      headers,
      credentials: "include",
    });
  } catch (failure) {
    if (options.signal?.aborted) throw failure;
    throw new Error("Cannot reach the API. Check your connection and retry.");
  }
  if (
    response.status === 401 &&
    !new URL(input, apiBaseUrl).pathname.startsWith("/api/auth/")
  )
    notifyExpired();
  return response;
}
export async function readJson(response: Response): Promise<unknown> {
  try {
    return await response.json();
  } catch {
    throw new Error("The API returned an unreadable response. Please retry.");
  }
}
export async function authRequest(
  path: string,
  body?: unknown,
): Promise<AuthPayload | null> {
  const response = await apiFetch(
    `${apiBaseUrl}/api/auth/${path}`,
    body
      ? {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        }
      : {},
  );
  if (response.status === 204 && response.ok) return null;
  const data = await readJson(response);
  if (!response.ok) {
    const value = data as { error?: { message?: string } };
    throw new Error(
      value?.error?.message ?? `Request failed (${response.status}).`,
    );
  }
  if (!data || typeof data !== "object")
    throw new Error("Unexpected session response.");
  const value = data as Partial<AuthPayload>;
  const user = value.user;
  if (
    typeof value.csrf_token !== "string" ||
    value.csrf_token.length < 20 ||
    typeof value.expires_at !== "string" ||
    (user !== null &&
      (!user ||
        typeof user.id !== "string" ||
        typeof user.username !== "string" ||
        typeof user.is_admin !== "boolean"))
  )
    throw new Error("Unexpected session response.");
  return value as AuthPayload;
}
let bootstrapRequest: Promise<AuthPayload | null> | null = null;
export function loadSession() {
  if (!bootstrapRequest)
    bootstrapRequest = authRequest("session").finally(() => {
      bootstrapRequest = null;
    });
  return bootstrapRequest;
}
