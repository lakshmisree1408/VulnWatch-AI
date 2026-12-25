import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { AgentAnalysis } from "./AgentAnalysis";
import { analyzeAgents } from "../platformApi";
vi.mock("../platformApi", () => ({
  analyzeAgents: vi.fn(),
  safeExternalUrl: (url: string) => url,
}));
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});
it("submits deterministic analysis and displays real returned statuses", async () => {
  vi.mocked(analyzeAgents).mockResolvedValue({
    request_id: "test",
    status: "no_evidence",
    research: { records: [], limitations: [] },
    risk: null,
    remediation: null,
    references: [],
    executions: [
      { agent: "research", status: "completed", duration_ms: 2, error: null },
      { agent: "risk", status: "skipped", duration_ms: 0, error: null },
    ],
    mode: "deterministic",
    llm_used: false,
    generated_at: "2026-11-06",
    duration_ms: 2,
  });
  render(<AgentAnalysis />);
  fireEvent.change(screen.getByRole("textbox", { name: "Analysis request" }), {
    target: { value: "CVE-2026-116533" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Analyze evidence" }));
  expect(await screen.findByText("Workflow: no_evidence")).toBeTruthy();
  expect(screen.getByText(/LLM used: no/)).toBeTruthy();
  expect(screen.getByText("skipped · 0ms")).toBeTruthy();
});
it("displays errors without fabricating results", async () => {
  vi.mocked(analyzeAgents).mockRejectedValue(new Error("Database unavailable"));
  render(<AgentAnalysis />);
  fireEvent.change(screen.getByRole("textbox"), { target: { value: "test" } });
  fireEvent.click(screen.getByRole("button", { name: "Analyze evidence" }));
  expect((await screen.findByRole("alert")).textContent).toContain(
    "Database unavailable",
  );
  expect(screen.queryByText("Workflow: completed")).toBeNull();
});
it("distinguishes custom priority, published severity and unavailable remediation", async () => {
  vi.mocked(analyzeAgents).mockResolvedValue({
    request_id: "fixture",
    status: "completed",
    research: { records: [], limitations: [] },
    risk: {
      methodology: "Fixture rules",
      findings: [
        {
          cve_id: "CVE-2099-0001",
          published_severity: "CRITICAL",
          cvss_score: 9.8,
          known_exploitation: "Not listed; exploitation is not ruled out.",
          potential_impact: "Potential impact from fixture description.",
          exposure: "Unknown organizational exposure.",
          explanation: ["Custom priority is not CVSS."],
          limitations: ["Products unavailable."],
          priority: "P2",
          evidence_completeness: "partial",
          impact_evidence: [],
          evidence_dimensions: {},
        },
      ],
    },
    remediation: {
      findings: [
        {
          cve_id: "CVE-2099-0001",
          status: "unavailable",
          guidance: null,
          guidance_source: null,
          references: [],
          limitations: ["No fixed version inferred."],
          fixed_versions: [],
          verification: "Unavailable",
        },
      ],
    },
    references: [],
    executions: [],
    mode: "deterministic",
    llm_used: false,
    generated_at: "2099-01-01",
    duration_ms: 1,
  });
  render(<AgentAnalysis />);
  fireEvent.change(screen.getByRole("textbox"), {
    target: { value: "fixture" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Analyze evidence" }));
  await screen.findByText("Custom priority: P2");
  expect(screen.getByText("Published CVSS: 9.8")).toBeTruthy();
  expect(screen.getByText("Unknown organizational exposure.")).toBeTruthy();
  expect(
    screen.getByText(
      "No verified remediation guidance in the stored evidence.",
    ),
  ).toBeTruthy();
});

it('shows actual retrieval channels without inventing confidence',async()=>{
 vi.mocked(analyzeAgents).mockResolvedValue({request_id:'retrieval-fixture',status:'no_evidence',research:{records:[],limitations:[],retrieval:{strategy:'reciprocal_rank_fusion',keyword_candidates:4,semantic_candidates:0,rrf_k:60,degraded:true}},risk:null,remediation:null,references:[],executions:[],mode:'deterministic',llm_used:false,generated_at:'2026-11-07',duration_ms:1});render(<AgentAnalysis/>);fireEvent.change(screen.getByRole('textbox'),{target:{value:'test'}});fireEvent.click(screen.getByRole('button',{name:'Analyze evidence'}));await screen.findByLabelText('Retrieval evidence selection');expect(screen.getByText(/Keyword candidates: 4/)).toBeTruthy();expect(screen.getByText(/Semantic retrieval was unavailable/)).toBeTruthy();
});
