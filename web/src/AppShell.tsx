import { useState } from "react";
import QueueDashboard from "./modules/queue/components/QueueDashboard";
import PoliciesDashboard from "./modules/policies/components/PoliciesDashboard";
import GrantsDashboard from "./modules/grants/components/GrantsDashboard";
import AuditDashboard from "./modules/audit/components/AuditDashboard";
import AgentsDashboard from "./modules/agents/components/AgentsDashboard";
import SettingsPanel from "./modules/settings/components/SettingsPanel";
import { useQueueStream } from "./modules/queue/hooks/useQueueStream";
import { useQueue } from "./modules/queue/stores/queue";
import { usePreferences } from "./modules/settings/stores/preferences";

interface AppShellProps {
  username: string;
  error: string;
  onDecide: (id: string, kind: "approve" | "deny", reason?: string) => void;
  pollQueue: () => Promise<void>;
}

export default function AppShell({ username, error, onDecide, pollQueue }: AppShellProps) {
  const [section, setSection] = useState<"queue" | "policies" | "grants" | "logs" | "agents" | "settings">("queue");
  const queueCount = useQueue((s) => s.queue.length);
  const showSessionInfo = usePreferences((s) => s.showSessionInfo);

  // stream lives in the shell, not in the queue view — SSE must survive switching to Settings
  useQueueStream(pollQueue);

  return (
    <div className="shell">
      {__BUILD_ENV__ !== "" && (
        <div className="staging-strip">
          <span>{__BUILD_ENV__.toUpperCase()}</span>
          <span>commit {__BUILD_COMMIT__}</span>
        </div>
      )}
      <header className="shell-top">
        <div className="header-left">
          <div className="shell-brand">
            <h1 className="shell-brand-title">AgentGate</h1>
          </div>
          <nav className="tabs" aria-label="Sections">
            <button
              type="button"
              className={`tab${section === "queue" ? " active" : ""}`}
              aria-current={section === "queue" ? "page" : undefined}
              onClick={() => setSection("queue")}
            >
              Queue
              <span className="count-pill">{queueCount}</span>
            </button>
            <button
              type="button"
              className={`tab${section === "policies" ? " active" : ""}`}
              aria-current={section === "policies" ? "page" : undefined}
              onClick={() => setSection("policies")}
            >
              Policies
            </button>
            <button
              type="button"
              className={`tab${section === "grants" ? " active" : ""}`}
              aria-current={section === "grants" ? "page" : undefined}
              onClick={() => setSection("grants")}
            >
              Grants
            </button>
            <button
              type="button"
              className={`tab${section === "logs" ? " active" : ""}`}
              aria-current={section === "logs" ? "page" : undefined}
              onClick={() => setSection("logs")}
            >
              Logs
            </button>
            <button
              type="button"
              className={`tab${section === "agents" ? " active" : ""}`}
              aria-current={section === "agents" ? "page" : undefined}
              onClick={() => setSection("agents")}
            >
              Agents
            </button>
          </nav>
        </div>
        <div className="header-right">
          {showSessionInfo && (
            <span className="shell-user">
              <span className="shell-avatar" aria-hidden="true">{username[0]?.toUpperCase()}</span>
              {username}
            </span>
          )}
          <button
            type="button"
            className="icon-btn"
            aria-pressed={section === "settings"}
            onClick={() => setSection("settings")}
          >
            Settings
          </button>
        </div>
      </header>
      <main className="shell-main">
        <div className="container">
          {(() => {
            if (section === "queue") return <QueueDashboard error={error} onDecide={onDecide} />;
            if (section === "policies") return <PoliciesDashboard />;
            if (section === "grants") return <GrantsDashboard />;
            if (section === "logs") return <AuditDashboard />;
            if (section === "agents") return <AgentsDashboard />;
            return <SettingsPanel />;
          })()}
        </div>
      </main>
    </div>
  );
}
