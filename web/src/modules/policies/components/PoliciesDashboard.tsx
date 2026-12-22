import { useEffect, useState } from "react";
import { api, jsonPost } from "../../../lib/api";
import { useSession } from "../../auth/stores/session";

// mirrors QueueDashboard's RISK labels — kept local, no shared module until a third caller
const TIER: Record<string, { cls: string; label: string }> = {
  LSafe: { cls: "safe", label: "L1" },
  LReview: { cls: "review", label: "L2" },
  LDanger: { cls: "danger", label: "L3" },
};

// documented domain semantics only — no invented matchers or percentages
const TIERS = [
  { level: "LSafe", behavior: "Auto-execute + log" },
  { level: "LReview", behavior: "Queue approval + Ed25519 sign" },
  { level: "LDanger", behavior: "Strict review + approval" },
];

interface Verdict {
  level: string;
  family: string;
}

export default function PoliciesDashboard() {
  const setView = useSession((s) => s.setView);
  const [command, setCommand] = useState("");
  const [verdict, setVerdict] = useState<Verdict | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    const trimmed = command.trim();
    if (!trimmed) {
      setVerdict(null);
      setLoading(false);
      setError("");
      return;
    }
    setLoading(true);
    // a stale answer must not overwrite a newer verdict — cancel the in-flight one on change
    let cancelled = false;
    const timer = setTimeout(async () => {
      const { status, body } = await api("console/classify", jsonPost({ command: trimmed }));
      if (cancelled) return;
      setLoading(false);
      if (status === 401) {
        setVerdict(null);
        setError("");
        setView("login");
      } else if (status === 200 && body?.level) {
        setVerdict({ level: body.level, family: body.family ?? "" });
        setError("");
      } else {
        setVerdict(null);
        setError(status === 0 ? "Gateway unreachable" : "Classification failed");
      }
    }, 250);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [command]);

  const tier = verdict ? TIER[verdict.level] ?? { cls: "review", label: verdict.level } : null;

  return (
    <section className="panel" aria-label="Policies dry-run">
      <div className="panel-head">
        <h2 className="panel-title" id="policies-caption">
          Policies
        </h2>
      </div>
      <div className="dry-bar">
        <label htmlFor="dry-command" className="sr-only">
          Command to classify
        </label>
        <input
          id="dry-command"
          type="text"
          value={command}
          onChange={(e) => setCommand(e.target.value)}
          placeholder="docker restart nginx"
          spellCheck={false}
          autoComplete="off"
          autoCapitalize="none"
          enterKeyHint="done"
        />
      </div>
      {/* live region stays mounted: a region that is shown rather than changed is not announced reliably */}
      <div className="dry-verdict" aria-live="polite">
        {loading && <span className="dry-hint">classifying…</span>}
        {!loading && tier && (
          <>
            <span className={`level-badge ${tier.cls}`}>{tier.label}</span>
            {verdict?.family && <code className="cmd-family">{verdict.family}</code>}
          </>
        )}
        {!loading && !tier && !error && (
          <span className="dry-hint">Type a command — the gateway classifies it in real time (read-only; policies are configured in gateway.toml)</span>
        )}
        {!loading && !tier && error && <span className="error">{error}</span>}
      </div>
      <div className="table-wrap" role="region" tabIndex={0} aria-labelledby="policies-caption">
        <table>
          <thead>
            <tr>
              <th scope="col">Tier</th>
              <th scope="col">Behavior</th>
            </tr>
          </thead>
          <tbody>
            {TIERS.map((t) => {
              const badge = TIER[t.level];
              return (
                <tr key={t.level}>
                  <td className="risk-cell">
                    <span className={`level-badge ${badge.cls}`}>{badge.label}</span>
                  </td>
                  <td>{t.behavior}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}
