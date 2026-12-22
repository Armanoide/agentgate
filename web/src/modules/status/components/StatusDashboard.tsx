import { useEffect, useState } from "react";
import { api } from "../../../lib/api";
import { useSession } from "../../auth/stores/session";

interface Health {
  version: string;
  uptime_sec: number;
  queue_depth: number | null;
  dependencies: Record<string, string>;
}

const DEPENDENCIES = [
  ["Postgres", "postgres"],
  ["Valkey", "valkey"],
  ["Signer", "signer"],
  ["OpenBao", "openbao"],
] as const;

// honest two-unit display: "12 s" / "3 m 4 s" / "2 h 1 m"
function formatUptime(sec: number): string {
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (h > 0) return `${h} h ${m} m`;
  if (m > 0) return `${m} m ${s} s`;
  return `${s} s`;
}

export default function StatusDashboard() {
  const setView = useSession((s) => s.setView);
  const [health, setHealth] = useState<Health | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  async function load() {
    setLoading(true);
    const { status, body } = await api("console/health");
    if (status === 200 && body?.version != null) {
      setHealth({
        version: body.version,
        uptime_sec: body.uptime_sec ?? 0,
        queue_depth: body.queue_depth ?? null,
        dependencies: body.dependencies ?? {},
      });
      setError("");
    } else if (status === 401) {
      setHealth(null);
      setError("");
      setView("login");
    } else {
      setHealth(null);
      setError(status === 0 ? "Gateway unreachable" : "Health probe failed");
    }
    setLoading(false);
  }

  // one probe on mount — refresh is the operator's button, never a poll
  useEffect(() => {
    load();
  }, []);

  return (
    <div className="status-section">
      <h3 className="settings-subheading" id="status-caption">Gateway status</h3>
      {/* live region stays mounted: a region that is shown rather than changed is not announced reliably */}
      <div className="table-wrap" role="region" tabIndex={0} aria-labelledby="status-caption" aria-live="polite">
        {error && <p className="error">{error}</p>}
        <table>
          <thead>
            <tr>
              <th scope="col">Metric</th>
              <th scope="col">Value</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>Version</td>
              <td>
                <code className="cmd">{health?.version ?? "—"}</code>
              </td>
            </tr>
            <tr>
              <td>Uptime</td>
              <td>
                <code className="cmd">{health ? formatUptime(health.uptime_sec) : "—"}</code>
              </td>
            </tr>
            <tr>
              <td>Queue depth</td>
              <td>
                <code className="cmd">{health?.queue_depth != null ? health.queue_depth : "—"}</code>
              </td>
            </tr>
            {DEPENDENCIES.map(([label, key]) => (
              <tr key={key}>
                <td>{label}</td>
                <td>
                  <code className="cmd">{health?.dependencies[key] ?? "—"}</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <button type="button" className="icon-btn" onClick={load} disabled={loading}>
        {loading ? "Loading…" : "Refresh"}
      </button>
    </div>
  );
}
