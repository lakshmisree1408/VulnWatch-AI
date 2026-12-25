export type Health = {
  status: "ok";
  service: string;
  environment: string;
  version: string;
};
export { apiBaseUrl } from "./apiBase";
import { apiBaseUrl } from "./apiBase";
import { apiFetch } from "./http";

export async function fetchHealth(signal: AbortSignal): Promise<Health> {
  const response = await apiFetch(`${apiBaseUrl}/api/health`, { signal });
  if (!response.ok) throw new Error(`API returned HTTP ${response.status}`);
  const data: unknown = await response.json();
  if (
    typeof data !== "object" ||
    data === null ||
    !("status" in data) ||
    data.status !== "ok" ||
    !("service" in data) ||
    typeof data.service !== "string" ||
    !("environment" in data) ||
    typeof data.environment !== "string" ||
    !("version" in data) ||
    typeof data.version !== "string"
  ) {
    throw new Error("The API returned an unexpected health response.");
  }
  return data as Health;
}

export type Vulnerability = {
  cve_id: string;
  description: string;
  published_at: string;
  last_modified_at: string;
  cvss_score: number | null;
  severity: string | null;
  is_kev: boolean;
  kev_date_added: string | null;
};
export type VulnerabilityDetail = Vulnerability & {
  affected_software: unknown[];
  source_references: unknown[];
  nvd_data: Record<string, unknown>;
  cisa_data: Record<string, unknown> | null;
  created_at: string;
  updated_at: string;
};
export type VulnerabilityPage = {
  items: Vulnerability[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
};
export type SourceStatus = {
  last_success_at: string | null;
  watermark: string | null;
  latest_status: string | null;
  latest_error: string | null;
};
export type Stats = {
  total: number;
  kev_count: number;
  // Optional so an older API can still render without inventing a catalog count.
  kev_catalog_count?: number;
  severity_distribution: Record<string, number>;
  recent: Vulnerability[];
  sources: Record<string, SourceStatus>;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function isVulnerability(value: unknown): value is Vulnerability {
  return (
    isRecord(value) &&
    typeof value.cve_id === "string" &&
    typeof value.description === "string" &&
    typeof value.published_at === "string" &&
    typeof value.last_modified_at === "string" &&
    (value.cvss_score === null || typeof value.cvss_score === "number") &&
    (value.severity === null || typeof value.severity === "string") &&
    typeof value.is_kev === "boolean" &&
    (value.kev_date_added === null || typeof value.kev_date_added === "string")
  );
}
function isPage(value: unknown): value is VulnerabilityPage {
  return (
    isRecord(value) &&
    Array.isArray(value.items) &&
    value.items.every(isVulnerability) &&
    ["total", "page", "page_size", "total_pages"].every(
      (key) => typeof value[key] === "number",
    )
  );
}
function isDetail(value: unknown): value is VulnerabilityDetail {
  return (
    isRecord(value) &&
    Array.isArray(value.affected_software) &&
    Array.isArray(value.source_references) &&
    isRecord(value.nvd_data) &&
    (value.cisa_data === null || isRecord(value.cisa_data)) &&
    typeof value.created_at === "string" &&
    typeof value.updated_at === "string" &&
    isVulnerability(value)
  );
}
function isStats(value: unknown): value is Stats {
  return (
    isRecord(value) &&
    typeof value.total === "number" &&
    typeof value.kev_count === "number" &&
    (value.kev_catalog_count === undefined ||
      (typeof value.kev_catalog_count === "number" &&
        Number.isInteger(value.kev_catalog_count) && value.kev_catalog_count >= 0)) &&
    isRecord(value.severity_distribution) &&
    Object.values(value.severity_distribution).every(
      (n) => typeof n === "number",
    ) &&
    Array.isArray(value.recent) &&
    value.recent.every(isVulnerability) &&
    isRecord(value.sources) &&
    ["nvd", "cisa"].every((key) => {
      const source = (value.sources as Record<string, unknown>)[key];
      return (
        isRecord(source) &&
        ["last_success_at", "watermark", "latest_status", "latest_error"].every(
          (field) =>
            source[field] === null || typeof source[field] === "string",
        )
      );
    })
  );
}
async function request<T>(
  path: string,
  signal: AbortSignal,
  validate: (value: unknown) => value is T,
): Promise<T> {
  const response = await apiFetch(`${apiBaseUrl}${path}`, {
    signal: AbortSignal.any([signal, AbortSignal.timeout(15000)]),
  });
  const data: unknown = await response.json();
  if (!response.ok) {
    const message =
      isRecord(data) &&
      isRecord(data.error) &&
      typeof data.error.message === "string"
        ? data.error.message
        : `API returned HTTP ${response.status}`;
    throw new Error(message);
  }
  if (!validate(data))
    throw new Error("Unexpected vulnerability API response.");
  return data;
}
export const loadStats = (signal: AbortSignal) =>
  request("/api/vulnerabilities/stats", signal, isStats);
export const loadVulnerabilities = (
  params: URLSearchParams,
  signal: AbortSignal,
) => request(`/api/vulnerabilities?${params}`, signal, isPage);
export const loadVulnerability = (id: string, signal: AbortSignal) =>
  request(`/api/vulnerabilities/${encodeURIComponent(id)}`, signal, isDetail);

export type SemanticHit = Vulnerability & {
  distance: number;
  cosine_similarity: number;
  source_references: unknown[];
};
export type SemanticResponse = {
  query: string;
  items: SemanticHit[];
  indexed_count: number;
  candidates_examined: number;
  stale_candidates_skipped: number;
  distance_metric: string;
  distance_semantics: string;
  index_note: string;
};
function isSemanticResponse(value: unknown): value is SemanticResponse {
  return (
    isRecord(value) &&
    typeof value.query === "string" &&
    typeof value.indexed_count === "number" &&
    typeof value.candidates_examined === "number" &&
    typeof value.stale_candidates_skipped === "number" &&
    typeof value.distance_metric === "string" &&
    typeof value.distance_semantics === "string" &&
    typeof value.index_note === "string" &&
    Array.isArray(value.items) &&
    value.items.every(
      (item) =>
        isRecord(item) &&
        typeof item.distance === "number" &&
        typeof item.cosine_similarity === "number" &&
        Array.isArray(item.source_references) &&
        isVulnerability(item),
    )
  );
}
export const loadSemanticSearch = (
  params: URLSearchParams,
  signal: AbortSignal,
) => request(`/api/search/semantic?${params}`, signal, isSemanticResponse);

export type ChatHistoryMessage = {
  role: "user" | "assistant";
  content: string;
};
export type ChatResponse = {
  answer: string;
  claims: {
    kind: "fact" | "analysis" | "remediation";
    cve_id: string;
    field: string;
    text: string;
    quote: string;
  }[];
  supporting_cve_ids: string[];
  sources: { cve_id: string; title: string; url: string }[];
  retrieval: {
    strategy: string;
    rrf_k: number;
    keyword_candidates: number;
    semantic_candidates: number;
    evidence_cve_ids: string[];
    evidence_count: number;
    degraded: boolean;
    warnings: string[];
    latency_ms: number;
  };
  model: string | null;
  usage: {
    input_tokens: number | null;
    output_tokens: number | null;
    total_tokens: number | null;
    approximate_input_tokens: number;
  } | null;
  insufficient_evidence: boolean;
  generation: "llm" | "not_requested";
  latency_ms: number;
};
function isChatResponse(value: unknown): value is ChatResponse {
  return (
    isRecord(value) &&
    typeof value.answer === "string" &&
    typeof value.insufficient_evidence === "boolean" &&
    (value.model === null || typeof value.model === "string") &&
    ["llm", "not_requested"].includes(String(value.generation)) &&
    typeof value.latency_ms === "number" &&
    Array.isArray(value.claims) &&
    value.claims.every(
      (claim) =>
        isRecord(claim) &&
        ["fact", "analysis", "remediation"].includes(String(claim.kind)) &&
        ["cve_id", "field", "text", "quote"].every(
          (key) => typeof claim[key] === "string",
        ),
    ) &&
    Array.isArray(value.supporting_cve_ids) &&
    value.supporting_cve_ids.every((id) => typeof id === "string") &&
    Array.isArray(value.sources) &&
    value.sources.every(
      (source) =>
        isRecord(source) &&
        ["cve_id", "title", "url"].every(
          (key) => typeof source[key] === "string",
        ),
    ) &&
    isRecord(value.retrieval) &&
    typeof value.retrieval.strategy === "string" &&
    typeof value.retrieval.degraded === "boolean" &&
    [
      "rrf_k",
      "keyword_candidates",
      "semantic_candidates",
      "evidence_count",
      "latency_ms",
    ].every(
      (key) =>
        typeof (value.retrieval as Record<string, unknown>)[key] === "number",
    ) &&
    Array.isArray(value.retrieval.evidence_cve_ids) &&
    value.retrieval.evidence_cve_ids.every((id) => typeof id === "string") &&
    Array.isArray(value.retrieval.warnings) &&
    value.retrieval.warnings.every((warning) => typeof warning === "string") &&
    (value.usage === null ||
      (isRecord(value.usage) &&
        typeof value.usage.approximate_input_tokens === "number" &&
        ["input_tokens", "output_tokens", "total_tokens"].every(
          (key) =>
            (value.usage &&
              (value.usage as Record<string, unknown>)[key] === null) ||
            typeof (value.usage as Record<string, unknown>)[key] === "number",
        )))
  );
}
export async function chatAssistant(
  message: string,
  history: ChatHistoryMessage[],
  filters: { severity?: string; kev_only?: boolean },
  signal: AbortSignal,
): Promise<ChatResponse> {
  const response = await apiFetch(`${apiBaseUrl}/api/assistant/chat`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ message, history, filters }),
    signal: AbortSignal.any([signal, AbortSignal.timeout(90000)]),
  });
  const data: unknown = await response.json();
  if (!response.ok)
    throw new Error(
      isRecord(data) &&
        isRecord(data.error) &&
        typeof data.error.message === "string"
        ? data.error.message
        : `Assistant returned HTTP ${response.status}`,
    );
  if (!isChatResponse(data)) throw new Error("Unexpected assistant response.");
  return data;
}
