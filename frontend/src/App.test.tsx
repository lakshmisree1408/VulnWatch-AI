import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import App from "./App";
vi.mock("./hooks/useHealth", () => ({useHealth: () => ({connection: {state: "online"}, refresh: vi.fn()})}));
vi.mock("./components/AuthGate", () => ({AccountControls: () => null}));
vi.mock("./components/IntelligenceOverview", () => ({IntelligenceOverview: () => null}));
vi.mock("./components/Reports", () => ({Reports: () => null, MonitoringOverview: () => null}));
vi.mock("./components/AgentAnalysis", () => ({AgentAnalysis: () => <p>Evidence analysis page</p>}));
vi.mock("./components/AIAssistant", () => ({AIAssistant: () => <p>Assistant page</p>}));
afterEach(() => {cleanup(); vi.unstubAllEnvs();});
it("hides assistant entry points by default and retains analysis navigation", () => {
 vi.stubEnv("VITE_ENABLE_AI_ASSISTANT", undefined);
 render(<App/>);
 expect(screen.queryByRole("button", {name:"AI Assistant"})).toBeNull();
 expect(screen.queryByRole("button", {name:/Open assistant/})).toBeNull();
 fireEvent.click(screen.getByRole("button", {name:"Multi-Agent Analysis"}));
 expect(screen.getByText("Evidence analysis page")).toBeTruthy();
});
it("retains the assistant only behind an explicit future opt-in and exits when hidden", () => {
 vi.stubEnv("VITE_ENABLE_AI_ASSISTANT", "true");
 const view=render(<App/>);
 fireEvent.click(screen.getByRole("button", {name:"AI Assistant"}));
 expect(screen.getByText("Assistant page")).toBeTruthy();
 vi.stubEnv("VITE_ENABLE_AI_ASSISTANT", "false");view.rerender(<App/>);
 expect(screen.queryByText("Assistant page")).toBeNull();
 expect(screen.getByRole("heading", {name:"Overview"})).toBeTruthy();
});
