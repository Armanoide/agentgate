import { useEffect, useState } from "react";
import { api, jsonPost } from "../../../lib/api";
import { useSession } from "../../auth/stores/session";
import type { GrantRow } from "../types";

// remaining is a live integer of seconds — "4m 32s" / "1s"; formatRemaining's
// m:ss reads epoch deadlines, not a remaining count, so it does not fit here
function formatRemainingSec(sec: number): string {
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  if (m > 0) return `${m}m ${String(s).padStart(2, "0")}s`;
  return `${s}s`;
}

export default function GrantsDashboard() {
  const setView = useSession((s) => s.setView);
  const [grants, setGrants] = useState<GrantRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  async function load() {
    setLoading(true);
    const { status, body } = await api("console/grants");
    if (status === 200) {
      setGrants(body?.grants ?? []);
      setError("");
    } else if (status === 401) {
      setGrants([]);
      setError("");
      setView("login");
    } else {
      setGrants([]);
      setError(status === 0 ? "Gateway unreachable" : "Grants fetch failed");
    }
    setLoading(false);
  }

  async function revoke(row: GrantRow) {
    const { status } = await api(
      "console/grants/revoke",
      jsonPost({ agent: row.agent, family: row.family, target_host: row.target_host })
    );
    // 404 = already gone (expired or revoked elsewhere) — a refresh is the honest answer
    if (status === 200 || status === 404) {
      await load();
    } else if (status === 401) {
      setView("login");
    } else if (status === 0) {
      setError("Gateway unreachable");
    } else {
      setError("Revoke failed");
    }
  }

  // one fetch on mount — refresh is the operator's button, never a poll
  useEffect(() => {
    load();
  }, []);

  return (
    <section className="panel" aria-label="Grants">
      <div className="panel-head">
        <h2 className="panel-title" id="grants-caption">
          Grants
        </h2>
      </div>
      {/* live region stays mounted: a region that is shown rather than changed is not announced reliably */}
      <div className="table-wrap" role="region" tabIndex={0} aria-labelledby="grants-caption" aria-live="polite">
        {error && <p className="error">{error}</p>}
        <table>
          <thead>
            <tr>
              <th scope="col">Agent</th>
              <th scope="col">Scope</th>
              <th scope="col">Remaining</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            {grants.length === 0 && (
              <tr>
                <td className="empty-row" colSpan={4}>No active grants</td>
              </tr>
            )}
            {grants.map((row) => (
              <tr key={`${row.agent}-${row.family}-${row.target_host}`}>
                <td>
                  <code className="cmd">{row.agent}</code>
                </td>
                <td className="cmd-cell">
                  <code className="cmd" title={`${row.family} @ ${row.target_host}`}>
                    {row.family} @ {row.target_host}
                  </code>
                </td>
                <td>
                  <code className="cmd">{formatRemainingSec(row.remaining_sec)}</code>
                </td>
                <td>
                  <button type="button" className="deny" disabled={loading} onClick={() => revoke(row)}>
                    Revoke
                  </button>
                </td>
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
