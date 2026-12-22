import { useEffect, useState } from "react";
import { api } from "../../../lib/api";
import { useSession } from "../../auth/stores/session";
import type { AgentRow } from "../types";

export default function AgentsDashboard() {
  const setView = useSession((s) => s.setView);
  // null = never loaded successfully — "0 registered" would be a lie before the first fetch
  const [agents, setAgents] = useState<AgentRow[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  async function load() {
    setLoading(true);
    const { status, body } = await api("console/agents");
    if (status === 200) {
      setAgents(body?.agents ?? []);
      setError("");
    } else if (status === 401) {
      setAgents(null);
      setError("");
      setView("login");
    } else {
      setAgents(null);
      setError(status === 0 ? "Gateway unreachable" : "Agents inventory failed");
    }
    setLoading(false);
  }

  // one fetch on mount — refresh is the operator's button, never a poll
  useEffect(() => {
    load();
  }, []);

  return (
    <section className="panel" aria-label="Agent inventory">
      <div className="panel-head">
        <h2 className="panel-title" id="agents-caption">
          Agents
        </h2>
        <span className="shell-meta panel-sub">
          {agents === null ? "—" : `${agents.length} registered`}
        </span>
      </div>
      <p className="hint">Configured in gateway.toml — read-only, restart to apply changes</p>
      {/* live region stays mounted: a region that is shown rather than changed is not announced reliably */}
      <div className="table-wrap" role="region" tabIndex={0} aria-labelledby="agents-caption" aria-live="polite">
        {error && <p className="error">{error}</p>}
        <table>
          <thead>
            <tr>
              <th scope="col">Name</th>
              <th scope="col">Allowed hosts</th>
              <th scope="col">Allowed families</th>
              <th scope="col">Public key</th>
            </tr>
          </thead>
          <tbody>
            {agents !== null && agents.length === 0 && (
              <tr>
                <td className="empty-row" colSpan={4}>No agents configured</td>
              </tr>
            )}
            {agents?.map((row) => (
              <tr key={row.name}>
                <td className="mono">{row.name}</td>
                <td className="mono">{row.allowed_hosts.join(", ") || "—"}</td>
                <td className="mono">{row.allowed_families.join(", ") || "—"}</td>
                <td className="mono agents-key">{row.public_key}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <button type="button" className="icon-btn" onClick={load} disabled={loading}>
        {loading ? "Loading…" : "Refresh"}
      </button>
    </section>
  );
}
