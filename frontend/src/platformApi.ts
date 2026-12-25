import { apiFetch, readJson } from "./http";
import { apiBaseUrl } from "./api";
export type Reference = {
  cve_id: string;
  url: string;
  title: string;
  vendor_advisory?: boolean;
  provenance?: string;
};
export type AgentRecord = {
  cve_id: string;
  description: string;
  cvss_score: number | null;
  severity: string | null;
  is_kev: boolean;
  published_at: string;
  affected_software: unknown[];
  references: Reference[];
  required_action: string | null;
  limitations: string[];
};
export type RiskFinding = {
  cve_id: string;
  published_severity: string | null;
  cvss_score: number | null;
  known_exploitation: string;
  potential_impact: string;
  exposure: string;
  explanation: string[];
  limitations: string[];
  priority: string;
  evidence_completeness: string;
  impact_evidence: string[];
  evidence_dimensions: Record<string, boolean>;
};
export type RemediationFinding = {
  cve_id: string;
  status: "documented" | "unavailable";
  guidance: string | null;
  guidance_source: string | null;
  references: Reference[];
  limitations: string[];
  fixed_versions: string[];
  verification: string;
};
export type AnalysisResponse = {
  request_id: string;
  status: string;
  research: { records: AgentRecord[]; limitations: string[]; retrieval?: {strategy:string;keyword_candidates:number;semantic_candidates:number;rrf_k:number;degraded:boolean} } | null;
  risk: { findings: RiskFinding[]; methodology: string } | null;
  remediation: { findings: RemediationFinding[] } | null;
  references: Reference[];
  executions: {
    agent: string;
    status: string;
    duration_ms: number;
    error: { code: string; message: string } | null;
  }[];
  mode: "deterministic";
  llm_used: false;
  generated_at: string;
  duration_ms: number;
};
export async function platformRequest<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const response = await apiFetch(`${apiBaseUrl}${path}`, {
    ...options,
    headers: { "Content-Type": "application/json", ...options.headers },
    signal: options.signal ?? AbortSignal.timeout(60000),
  });
  if (response.status === 204) return undefined as T;
  const data: unknown = await readJson(response);
  if (!response.ok) {
    const value = data as { error?: { message?: string } };
    throw new Error(
      value?.error?.message ?? `Request failed (${response.status})`,
    );
  }
  if (typeof data !== "object" || data === null)
    throw new Error("Unexpected API response.");
  return data as T;
}
export const analyzeAgents = (query: string, signal?: AbortSignal) =>
  platformRequest<AnalysisResponse>("/api/agents/analyze", {
    method: "POST",
    body: JSON.stringify({ query }),
    signal,
  });
export function safeExternalUrl(value: string) {
  try {
    const url = new URL(value);
    return ["https:", "http:"].includes(url.protocol) &&
      !url.username &&
      !url.password
      ? url.href
      : null;
  } catch {
    return null;
  }
}
