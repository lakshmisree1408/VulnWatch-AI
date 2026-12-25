import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { AIAssistant } from "./AIAssistant";
import { chatAssistant } from "../api";
import type { ChatResponse } from "../api";
vi.mock("../api", () => ({ chatAssistant: vi.fn() }));
vi.mock("./VulnerabilityDetail", () => ({
  VulnerabilityDetail: ({
    id,
    onClose,
  }: {
    id: string;
    onClose: () => void;
  }) => (
    <div role="dialog">
      {id}
      <button onClick={onClose}>Close details</button>
    </div>
  ),
}));
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});
const response: ChatResponse = {
  answer:
    "Published fact · CVE-2025-10001\nTest-only remote execution advisory.",
  claims: [
    {
      kind: "fact",
      cve_id: "CVE-2025-10001",
      field: "description",
      text: "Test-only remote execution advisory.",
      quote: "Test-only remote execution advisory.",
    },
  ],
  supporting_cve_ids: ["CVE-2025-10001"],
  sources: [
    {
      cve_id: "CVE-2025-10001",
      title: "NVD CVE record",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2025-10001",
    },
  ],
  retrieval: {
    strategy: "reciprocal_rank_fusion",
    rrf_k: 60,
    keyword_candidates: 1,
    semantic_candidates: 1,
    evidence_cve_ids: ["CVE-2025-10001"],
    evidence_count: 1,
    degraded: false,
    warnings: [],
    latency_ms: 1,
  },
  model: "mock-test-provider",
  usage: {
    input_tokens: 10,
    output_tokens: 20,
    total_tokens: 30,
    approximate_input_tokens: 10,
  },
  insufficient_evidence: false,
  generation: "llm",
  latency_ms: 20,
};
function enter(text: string) {
  fireEvent.change(
    screen.getByRole("textbox", { name: "Ask a cybersecurity question" }),
    { target: { value: text } },
  );
  fireEvent.click(screen.getByRole("button", { name: "Send question" }));
}
describe("AI Assistant", () => {
  it("shows suggestions and prevents empty submission", () => {
    render(<AIAssistant />);
    expect(
      screen
        .getByRole("button", { name: "Send question" })
        .hasAttribute("disabled"),
    ).toBe(true);
    expect(
      screen.getByText("Understand the evidence behind the advisory."),
    ).toBeTruthy();
    expect(vi.mocked(chatAssistant)).not.toHaveBeenCalled();
  });
  it("submits a question and displays validated answer, citation and references", async () => {
    vi.mocked(chatAssistant).mockResolvedValue(response);
    render(<AIAssistant />);
    enter("Explain remote execution");
    await screen.findByText(response.answer, { normalizer: (text) => text });
    expect(vi.mocked(chatAssistant).mock.calls[0][0]).toBe(
      "Explain remote execution",
    );
    expect(vi.mocked(chatAssistant).mock.calls[0][1]).toEqual([]);
    fireEvent.click(screen.getByRole("button", { name: "CVE-2025-10001 ↗" }));
    expect(screen.getByRole("dialog").textContent).toContain("CVE-2025-10001");
    fireEvent.click(screen.getByRole("button", { name: "Close details" }));
    fireEvent.click(screen.getByText("Source references (1)"));
    expect(
      screen
        .getByRole("link", { name: "CVE-2025-10001 · NVD CVE record ↗" })
        .getAttribute("href"),
    ).toBe(response.sources[0].url);
  });
  it("displays loading, prevents duplicate requests, and clears an in-flight conversation", async () => {
    let resolve!: (value: ChatResponse) => void;
    vi.mocked(chatAssistant).mockReturnValue(
      new Promise((done) => {
        resolve = done;
      }),
    );
    render(<AIAssistant />);
    enter("First question");
    expect(screen.getByRole("status").textContent).toContain(
      "Retrieving evidence",
    );
    expect(
      screen
        .getByRole("button", { name: "Send question" })
        .hasAttribute("disabled"),
    ).toBe(true);
    const signal = vi.mocked(chatAssistant).mock.calls[0][3];
    fireEvent.click(screen.getByRole("button", { name: "Clear conversation" }));
    expect(signal.aborted).toBe(true);
    resolve(response);
    await waitFor(() => expect(screen.queryByText(response.answer)).toBeNull());
    expect(
      screen.getByText("Understand the evidence behind the advisory."),
    ).toBeTruthy();
  });
  it("shows provider errors and restores the question for retry", async () => {
    vi.mocked(chatAssistant).mockRejectedValue(
      new Error("AI generation is not configured."),
    );
    render(<AIAssistant />);
    enter("Explain CVE-2025-10001");
    expect((await screen.findByRole("alert")).textContent).toContain(
      "not configured",
    );
    expect((screen.getByRole("textbox") as HTMLTextAreaElement).value).toBe(
      "Explain CVE-2025-10001",
    );
  });
  it("sends selected filters and bounded conversation history", async () => {
    vi.mocked(chatAssistant).mockResolvedValue(response);
    render(<AIAssistant />);
    fireEvent.change(screen.getByRole("combobox", { name: "Severity" }), {
      target: { value: "HIGH" },
    });
    fireEvent.click(
      screen.getByRole("checkbox", { name: "Known exploited only" }),
    );
    enter("Question one");
    await screen.findByText(response.answer, { normalizer: (text) => text });
    enter("Question two");
    await waitFor(() =>
      expect(vi.mocked(chatAssistant)).toHaveBeenCalledTimes(2),
    );
    const call = vi.mocked(chatAssistant).mock.calls[1];
    expect(call[2]).toEqual({ severity: "HIGH", kev_only: true });
    expect(call[1].map((item) => item.role)).toEqual(["user", "assistant"]);
  });
  it("handles insufficient evidence without inventing sources", async () => {
    vi.mocked(chatAssistant).mockResolvedValue({
      ...response,
      answer: "Insufficient evidence in this stored dataset.",
      claims: [],
      supporting_cve_ids: [],
      sources: [],
      model: null,
      usage: null,
      insufficient_evidence: true,
      generation: "not_requested",
    });
    render(<AIAssistant />);
    enter("Unknown CVE");
    await screen.findByText("Insufficient evidence");
    expect(screen.queryByRole("link")).toBeNull();
    expect(screen.getByText(/No LLM request/)).toBeTruthy();
  });
  it("renders text safely and omits unsafe source links", async () => {
    vi.mocked(chatAssistant).mockResolvedValue({
      ...response,
      answer: "<script>malicious()</script>",
      sources: [
        {
          cve_id: "CVE-2025-10001",
          title: "Unsafe",
          url: "javascript:alert(1)",
        },
      ],
    });
    render(<AIAssistant />);
    enter("Test rendering");
    await screen.findByText("<script>malicious()</script>");
    expect(document.querySelector("script")).toBeNull();
    fireEvent.click(screen.getByText("Source references (1)"));
    expect(screen.queryByRole("link")).toBeNull();
  });
});
