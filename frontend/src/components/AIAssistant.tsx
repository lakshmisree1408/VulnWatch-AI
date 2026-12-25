import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { Bot, Send, ShieldCheck, Sparkles, Trash2 } from "lucide-react";
import { chatAssistant } from "../api";
import type { ChatHistoryMessage, ChatResponse } from "../api";
import { VulnerabilityDetail } from "./VulnerabilityDetail";

type Message = {
  id: number;
  role: "user" | "assistant";
  content: string;
  response?: ChatResponse;
};
const suggestions = [
  "Explain the stored SQL injection vulnerabilities.",
  "Which stored advisories describe authentication bypass?",
  "Explain CVE-2026-116533 using available evidence.",
];
function safeUrl(value: string) {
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
export function AIAssistant() {
  const [messages, setMessages] = useState<Message[]>([]);
  const [draft, setDraft] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [severity, setSeverity] = useState("");
  const [kev, setKev] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const active = useRef<AbortController | null>(null);
  const sequence = useRef(0);
  const end = useRef<HTMLDivElement>(null);
  useEffect(
    () => () => {
      active.current?.abort();
      active.current = null;
    },
    [],
  );
  useEffect(() => {
    end.current?.scrollIntoView?.({ block: "nearest", behavior: "auto" });
  }, [messages, loading]);
  function clear() {
    active.current?.abort();
    active.current = null;
    sequence.current += 1;
    setMessages([]);
    setDraft("");
    setError(null);
    setLoading(false);
    setSelected(null);
  }
  async function send(text: string) {
    const message = text.trim();
    if (!message || loading || active.current) return;
    const controller = new AbortController();
    active.current = controller;
    const turn = ++sequence.current;
    // Browser-only bounded history. Errors are not supplied as assistant evidence.
    const history: ChatHistoryMessage[] = messages
      .slice(-6)
      .map((item) => ({
        role: item.role,
        content: item.content.slice(0, 1000),
      }));
    setMessages((previous) => [
      ...previous.slice(-38),
      { id: turn, role: "user", content: message },
    ]);
    setDraft("");
    setError(null);
    setLoading(true);
    try {
      const response = await chatAssistant(
        message,
        history,
        {
          ...(severity ? { severity } : {}),
          ...(kev ? { kev_only: true } : {}),
        },
        controller.signal,
      );
      if (!controller.signal.aborted && sequence.current === turn)
        setMessages((previous) => [
          ...previous.slice(-39),
          {
            id: ++sequence.current,
            role: "assistant",
            content: response.answer,
            response,
          },
        ]);
    } catch (failure: unknown) {
      if (!controller.signal.aborted && sequence.current === turn) {
        setError(
          failure instanceof Error
            ? failure.message
            : "Assistant request failed.",
        );
        setDraft(message);
      }
    } finally {
      if (active.current === controller) {
        active.current = null;
        setLoading(false);
      }
    }
  }
  function submit(event: FormEvent) {
    event.preventDefault();
    void send(draft);
  }
  return (
    <section className="panel chat-panel" aria-label="AI Assistant chat">
      <div className="panel-heading">
        <div>
          <h2>
            <Bot size={18} /> Evidence-backed AI Assistant
          </h2>
          <p>Hybrid retrieval · cited advisory explanations</p>
        </div>
        <button
          className="button secondary"
          onClick={clear}
          disabled={!messages.length && !loading && !error}
        >
          <Trash2 size={14} />
          Clear conversation
        </button>
      </div>
      <div className="chat-notice">
        <ShieldCheck size={17} />
        <p>
          Answers use the stored advisory subset. Questions and selected public
          evidence are sent to the configured LLM provider. No conversation is
          saved by this application.
        </p>
      </div>
      <div
        className="chat-messages"
        aria-label="Conversation"
        aria-live="polite"
        aria-busy={loading}
      >
        {!messages.length && (
          <div className="chat-welcome">
            <div className="empty-icon">
              <Sparkles size={25} />
            </div>
            <h3>Understand the evidence behind the advisory.</h3>
            <p>
              Ask about a CVE, an attack pattern, or the available severity and
              exploitation data.
            </p>
            <div className="chat-suggestions">
              {suggestions.map((question) => (
                <button
                  key={question}
                  onClick={() => void send(question)}
                  className="button secondary"
                >
                  {question}
                </button>
              ))}
            </div>
          </div>
        )}
        {messages.map((item) => (
          <article className={`chat-message ${item.role}`} key={item.id}>
            <div className="chat-speaker">
              {item.role === "user" ? (
                "You"
              ) : (
                <>
                  <Bot size={14} />
                  VulnWatch AI
                </>
              )}
            </div>
            <p className="chat-text">{item.content}</p>
            {item.response && (
              <>
                {item.response.insufficient_evidence && (
                  <span className="muted-pill">Insufficient evidence</span>
                )}
                {!!item.response.supporting_cve_ids.length && (
                  <div className="chat-citations">
                    {item.response.supporting_cve_ids.map((id) => (
                      <button
                        key={id}
                        className="button secondary"
                        onClick={() => setSelected(id)}
                      >
                        {id} ↗
                      </button>
                    ))}
                  </div>
                )}
                {!!item.response.sources.length && (
                  <details className="chat-sources">
                    <summary>
                      Source references ({item.response.sources.length})
                    </summary>
                    <ul>
                      {item.response.sources.map((source, index) => {
                        const url = safeUrl(source.url);
                        return url ? (
                          <li key={index}>
                            <a href={url} target="_blank" rel="noreferrer">
                              {source.cve_id} · {source.title} ↗
                            </a>
                          </li>
                        ) : null;
                      })}
                    </ul>
                  </details>
                )}
                {!!item.response.claims.length && (
                  <details className="chat-sources">
                    <summary>Supporting evidence quotes</summary>
                    {item.response.claims.map((claim, index) => (
                      <blockquote key={index}>
                        <strong>
                          {claim.cve_id} · {claim.kind}
                        </strong>
                        <p>{claim.quote}</p>
                      </blockquote>
                    ))}
                  </details>
                )}
                {item.response.retrieval.warnings.map((warning, index) => (
                  <p className="chat-warning" key={index}>
                    {warning}
                  </p>
                ))}
                <div className="chat-metadata">
                  {item.response.model ?? "No LLM request"} ·{" "}
                  {item.response.retrieval.evidence_count} evidence records ·{" "}
                  {(item.response.latency_ms / 1000).toFixed(1)}s
                  {item.response.usage?.total_tokens != null &&
                    ` · ${item.response.usage.total_tokens} tokens`}
                </div>
              </>
            )}
          </article>
        ))}
        {loading && (
          <div role="status" className="chat-loading">
            <span className="tiny-dot" />
            Retrieving evidence and preparing a grounded answer…
          </div>
        )}
        {error && (
          <div className="data-message error" role="alert">
            <strong>Unable to complete this answer</strong>
            <p>{error}</p>
            <span>
              Your question is restored below. You can retry after correcting
              the issue.
            </span>
          </div>
        )}
        <div ref={end} />
      </div>
      <form className="chat-composer" onSubmit={submit}>
        <div className="chat-filters">
          <label>
            Severity
            <select
              value={severity}
              disabled={loading}
              onChange={(event) => setSeverity(event.target.value)}
            >
              <option value="">All severities</option>
              {["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"].map(
                (value) => (
                  <option key={value}>{value}</option>
                ),
              )}
            </select>
          </label>
          <label className="chat-kev">
            <input
              type="checkbox"
              checked={kev}
              disabled={loading}
              onChange={(event) => setKev(event.target.checked)}
            />
            Known exploited only
          </label>
        </div>
        <label htmlFor="assistant-question" className="sr-only">
          Ask a cybersecurity question
        </label>
        <textarea
          id="assistant-question"
          value={draft}
          maxLength={2000}
          rows={3}
          onChange={(event) => setDraft(event.target.value)}
          disabled={loading}
          placeholder="Ask about a CVE or security concern…"
        />
        <div className="chat-composer-footer">
          <span>
            {draft.length}/2000 · Verify cited advisories before acting.
          </span>
          <button
            className="button primary"
            type="submit"
            disabled={loading || !draft.trim()}
          >
            <Send size={14} />
            Send question
          </button>
        </div>
      </form>
      {selected && (
        <VulnerabilityDetail id={selected} onClose={() => setSelected(null)} />
      )}
    </section>
  );
}
