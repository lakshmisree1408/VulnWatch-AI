import {DemoNotice} from "./components/DemoNotice";
import { useNavigationDrawer } from "./hooks/useNavigationDrawer";
import { AccountControls } from "./components/AuthGate";
import { Reports, MonitoringOverview } from "./components/Reports";
import { PlatformSettings } from "./components/PlatformSettings";
import { SoftwareMonitoring } from "./components/SoftwareMonitoring";
import { useState, useRef, useCallback } from "react";
import {
  Activity,
  ArrowRight,
  Bot,
  ChevronLeft,
  ChevronRight,
  CircleHelp,
  FileBarChart2,
  LayoutDashboard,
  LockKeyhole,
  Menu,
  Monitor,
  Network,
  RefreshCw,
  Search,
  Settings,
  Shield,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import { useHealth } from "./hooks/useHealth";
import { AgentAnalysis } from "./components/AgentAnalysis";
import { AIAssistant } from "./components/AIAssistant";
import { IntelligenceOverview } from "./components/IntelligenceOverview";
import { VulnerabilityExplorer } from "./components/VulnerabilityExplorer";
import "./App.css";

const pages = [
  {
    name: "Overview",
    icon: LayoutDashboard,
    description: "Your vulnerability intelligence, at a glance.",
  },
  {
    name: "Vulnerability Explorer",
    icon: Search,
    description: "Explore vulnerability advisories from trusted sources.",
  },
  {
    name: "AI Assistant",
    icon: Bot,
    description: "A dedicated space for evidence-backed security answers.",
  },
  {
    name: "Multi-Agent Analysis",
    icon: Network,
    description: "Coordinated, deterministic vulnerability evidence analysis.",
  },
  {
    name: "Software Monitoring",
    icon: Monitor,
    description: "Keep your software inventory in view.",
  },
  {
    name: "Reports",
    icon: FileBarChart2,
    description: "Turn security intelligence into actionable reports.",
  },
  {
    name: "Settings",
    icon: Settings,
    description: "Workspace configuration and service details.",
  },
] as const;
type Page = (typeof pages)[number]["name"];

function App() {
  const assistantEnabled = import.meta.env.VITE_ENABLE_AI_ASSISTANT === "true";
  const [selectedPage, setPage] = useState<Page>("Overview");
  const page = !assistantEnabled && selectedPage === "AI Assistant" ? "Overview" : selectedPage;
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const navigation = useRef<HTMLElement | null>(null);
  const menuButton = useRef<HTMLButtonElement | null>(null);
  const closeNavigation = useCallback(() => setMobileOpen(false), []);
  useNavigationDrawer(mobileOpen, closeNavigation, navigation, menuButton);
  const { connection, refresh } = useHealth();
  const [refreshToken, setRefreshToken] = useState(0);
  function refreshAll() {
    refresh();
    setRefreshToken((value) => value + 1);
  }
  const current = pages.find((item) => item.name === page)!;
  const connected = connection.state === "online";
  function navigate(next: Page) {
    setPage(next);
    setMobileOpen(false);
    requestAnimationFrame(() => {
      document.getElementById("main")?.focus();
      window.scrollTo({ top: 0, behavior: "auto" });
    });
  }
  const statusLabel =
    connection.state === "checking"
      ? "Checking backend"
      : connected
        ? "Backend connected"
        : "Backend unavailable";
  return (
    <div className={`app-shell ${collapsed ? "is-collapsed" : ""}`}>
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      {mobileOpen && (
        <button
          className="sidebar-backdrop"
          aria-label="Close navigation"
          onClick={() => setMobileOpen(false)}
        />
      )}
      <aside
        ref={navigation}
        id="workspace-navigation"
        aria-label="Workspace navigation"
        role={mobileOpen ? "dialog" : undefined}
        aria-modal={mobileOpen ? true : undefined}
        className={`sidebar ${mobileOpen ? "mobile-open" : ""}`}
      >
        <a
          href="#overview"
          className="brand"
          onClick={() => navigate("Overview")}
          aria-label="VulnWatch AI overview"
        >
          <div className="brand-mark">
            <ShieldCheck size={25} />
          </div>
          <span className="brand-text">
            VulnWatch<span className="ai-label">AI</span>
          </span>
        </a>
        <button
          className="icon-button mobile-close"
          aria-label="Close navigation"
          onClick={() => setMobileOpen(false)}
        >
          <X size={20} />
        </button>
        <div className="workspace">
          <span className="workspace-avatar">V</span>
          <div>
            <strong>Security workspace</strong>
            <span>Local development</span>
          </div>
          <LockKeyhole size={13} />
        </div>
        <div className="nav-label">WORKSPACE</div>
        <nav aria-label="Main navigation">
          {pages.filter(({ name }) => assistantEnabled || name !== "AI Assistant").map(({ name, icon: Icon }) => (
            <button
              key={name}
              aria-label={name}
              title={collapsed ? name : undefined}
              className={`nav-item ${page === name ? "active" : ""}`}
              aria-current={page === name ? "page" : undefined}
              onClick={() => navigate(name)}
            >
              <Icon size={19} />
              <span>{name}</span>
              {name === "AI Assistant" && (
                <Sparkles size={13} className="nav-spark" />
              )}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="build-card">
            <div>
              <span className="tiny-dot" /> Phase 7 · Secure, evidence-based
              intelligence
            </div>
            <p>A secure starting point for your intelligence platform.</p>
            <span>
              Development preview <ArrowRight size={13} />
            </span>
          </div>
          <button
            className="collapse-button"
            onClick={() => setCollapsed(!collapsed)}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            aria-expanded={!collapsed}
          >
            {collapsed ? <ChevronRight size={18} /> : <ChevronLeft size={18} />}
            <span>Collapse sidebar</span>
          </button>
          <div className="profile">
            <span className="profile-avatar">LW</span>
            <div>
              <strong>Local workspace</strong>
              <span>Development environment</span>
            </div>
          </div>
        </div>
      </aside>
      <div className="main-shell" inert={mobileOpen}>
        <header className="topbar">
          <div className="breadcrumb">
            <button
              className="icon-button mobile-menu"
              aria-label="Open navigation"
              ref={menuButton}
              aria-controls="workspace-navigation"
              aria-expanded={mobileOpen}
              onClick={() => setMobileOpen(true)}
            >
              <Menu size={21} />
            </button>
            <Shield size={15} />
            <span>Workspace</span>
            <ChevronRight size={14} />
            <strong>{page}</strong>
          </div>
          <div className="topbar-right">
            <span className="preview-label">DEVELOPMENT</span>
            <a
              className="icon-button"
              href="https://nvd.nist.gov/"
              target="_blank"
              rel="noreferrer"
              aria-label="NVD documentation"
            >
              <CircleHelp size={19} />
            </a>
            <span className="top-avatar">V</span>
          </div>
        </header>
        <main id="main" tabIndex={-1}>
          <DemoNotice/>
          <div className="page-heading">
            <div>
              <div className="eyebrow">SECURITY INTELLIGENCE PLATFORM</div>
              <h1>{page}</h1>
              <p>{current.description}</p>
            </div>
            <button
              className="button secondary"
              onClick={refreshAll}
              disabled={connection.state === "checking"}
            >
              <RefreshCw
                size={15}
                className={connection.state === "checking" ? "spin" : ""}
              />
              Refresh status
            </button>
          </div>
          <div
            className={`connection-banner ${connection.state}`}
            role="status"
          >
            <span className="connection-icon">
              <Activity size={17} />
            </span>
            <div>
              <strong>{statusLabel}</strong>
              <span>
                {connected
                  ? "Your API is responding. Database intelligence is loaded separately."
                  : connection.state === "checking"
                    ? "Contacting the FastAPI health endpoint…"
                    : "Start the FastAPI server to connect your workspace."}
              </span>
            </div>
            <span className="endpoint-tag">GET /api/health</span>
            <span className="status-dot" />
          </div>
          {page === "Overview" ? (
            <>
              <section className="welcome-panel">
                <div className="welcome-content">
                  <span className="pill">
                    <Sparkles size={12} /> YOUR SECURITY COMMAND CENTER
                  </span>
                  <h2>
                    Clarity in a world
                    <br />
                    of vulnerabilities.
                  </h2>
                  <p>
                    Monitor trusted advisories. Understand the impact.
                    <br className="desktop-break" /> Make informed security
                    decisions, all in one place.
                  </p>
                  <button
                    className="button primary"
                    onClick={() => navigate("Vulnerability Explorer")}
                  >
                    Explore vulnerabilities <ArrowRight size={16} />
                  </button>
                </div>
                <div className="shield-art" aria-hidden="true">
                  <div className="orbit orbit-one" />
                  <div className="orbit orbit-two" />
                  <div className="orbit orbit-three" />
                  <div className="art-cross cross-one">+</div>
                  <div className="art-cross cross-two">+</div>
                  <div className="shield-core">
                    <ShieldCheck size={92} strokeWidth={1} />
                  </div>
                  <div className="art-tag">
                    <span className="tiny-dot" /> BUILT FOR AWARENESS
                  </div>
                </div>
              </section>
              <IntelligenceOverview
                refreshToken={refreshToken}
                onExplore={() => navigate("Vulnerability Explorer")}
              />
              <MonitoringOverview />
              {assistantEnabled && <section className="assistant-teaser">
                <div className="teaser-icon">
                  <Bot size={24} />
                </div>
                <div>
                  <h3>Your security copilot, grounded in evidence</h3>
                  <p>
                    Ask questions. Get context. Understand advisories with
                    evidence-backed AI.
                  </p>
                </div>
                <button
                  className="button secondary"
                  onClick={() => navigate("AI Assistant")}
                >
                  Open assistant <ArrowRight size={15} />
                </button>
              </section>}
            </>
          ) : page === "Vulnerability Explorer" ? (
            <VulnerabilityExplorer refreshToken={refreshToken} />
          ) : page === "AI Assistant" ? (
            <AIAssistant />
          ) : page === "Multi-Agent Analysis" ? (
            <AgentAnalysis />
          ) : page === "Software Monitoring" ? (
            <SoftwareMonitoring />
          ) : page === "Settings" ? (
            <PlatformSettings />
          ) : (
            <Reports />
          )}
          <AccountControls />
          <footer className="page-footer">
            <span>
              <Shield size={13} /> VulnWatch AI{" "}
              <span className="footer-divider">/</span> Built for informed
              defense.
            </span>
            <span>
              Phase 7 · Secure, evidence-based intelligence{" "}
              <span className="tiny-dot" />
            </span>
          </footer>
        </main>
      </div>
    </div>
  );
}
export default App;
