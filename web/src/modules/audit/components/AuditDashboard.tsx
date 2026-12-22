import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../../../lib/api";
import { formatDateTime } from "../../../lib/format";
import { usePreferences } from "../../settings/stores/preferences";
import { useSession } from "../../auth/stores/session";
import type { AgentRow } from "../../agents/types";
import type { ChainStatus, HistoryEntry } from "../types";

const LEVEL_CLS: Record<string, string> = {
  LSafe: "safe",
  LReview: "review",
  LDanger: "danger",
};

// chain verdict reuses the level-badge tints: ok green, error amber, broken red
const CHAIN_CLS: Record<ChainStatus["status"], string> = {
  ok: "safe",
  error: "review",
  broken: "danger",
};

const detail = (row: HistoryEntry) =>
  row.kind === "command" ? row.command_raw ?? "—" : `${row.decided_by ?? "?"} · ${row.outcome ?? "?"}`;

const PAGE_SIZE = 50;

interface Filters {
  agent: string;
  host: string;
  pattern: string;
  level: string;
  from: string;
  to: string;
}

const EMPTY_FILTERS: Filters = { agent: "", host: "", pattern: "", level: "", from: "", to: "" };

function buildQuery(filters: Filters): string {
  const params = new URLSearchParams();
  if (filters.agent.trim()) params.set("agent", filters.agent.trim());
  if (filters.host.trim()) params.set("host", filters.host.trim());
  if (filters.pattern.trim()) params.set("pattern", filters.pattern.trim());
  if (filters.level) params.set("level", filters.level);
  if (filters.from) {
    const start = Math.floor(new Date(`${filters.from}T00:00:00`).getTime() / 1000);
    if (!Number.isNaN(start)) params.set("from", String(start));
  }
  if (filters.to) {
    // next local midnight — backend compares ts <= to, so the whole end day is included
    const end = new Date(`${filters.to}T00:00:00`);
    end.setDate(end.getDate() + 1);
    const seconds = Math.floor(end.getTime() / 1000);
    if (!Number.isNaN(seconds)) params.set("to", String(seconds));
  }
  return params.toString();
}

function ChainRow({ chain }: { chain: ChainStatus }) {
  return (
    <>
      <td>
        <span className={`level-badge ${CHAIN_CLS[chain.status]}`}>{chain.status}</span>
      </td>
      <td>
        <code className="cmd">{chain.count ?? "—"}</code>
      </td>
      <td>
        <code className="cmd">{chain.position != null ? `row ${chain.position}` : "—"}</code>
      </td>
      <td className="cmd-cell">
        <code className="cmd" title={chain.reason ?? undefined}>{chain.reason ?? "—"}</code>
      </td>
    </>
  );
}

export default function AuditDashboard() {
  const timeFormat = usePreferences((s) => s.timeFormat);
  const setView = useSession((s) => s.setView);
  const [entries, setEntries] = useState<HistoryEntry[]>([]);
  const [chain, setChain] = useState<{ commands: ChainStatus; decisions: ChainStatus } | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [offset, setOffset] = useState(0);
  const [total, setTotal] = useState(0);
  const [draft, setDraft] = useState<Filters>(EMPTY_FILTERS);
  const [query, setQuery] = useState("");
  const [agents, setAgents] = useState<AgentRow[]>([]);
  const mounted = useRef(false);

  useEffect(() => {
    api("console/agents").then(({ status, body }) => {
      if (status === 401) setView("login");
      else if (status === 200) setAgents(body?.agents ?? []);
    });
  }, [setView]);

  const agentOptions = useMemo(() => {
    const names = new Set(agents.map((a) => a.name));
    for (const row of entries) names.add(row.agent);
    if (draft.agent) names.add(draft.agent);
    return [...names].filter(Boolean).sort();
  }, [agents, entries, draft.agent]);

  const hostOptions = useMemo(() => {
    const hosts = new Set(agents.flatMap((a) => a.allowed_hosts));
    for (const row of entries) hosts.add(row.target_host);
    if (draft.host) hosts.add(draft.host);
    return [...hosts].filter(Boolean).sort();
  }, [agents, entries, draft.host]);

  // chain-status rehashes both chains, so only mount and Refresh fetch it
  async function load(withChain: boolean, filterQuery: string, pageOffset: number) {
    setLoading(true);
    const suffix = filterQuery ? `&${filterQuery}` : "";
    const [history, status] = await Promise.all([
      api(`console/history?limit=${PAGE_SIZE}&offset=${pageOffset}${suffix}`),
      withChain ? api("console/chain-status") : Promise.resolve(null),
    ]);
    const chainBody = status?.body;
    const chainOk = !withChain || (chainBody?.commands && chainBody.decisions);
    if (chainBody?.commands && chainBody.decisions) {
      setChain({ commands: chainBody.commands, decisions: chainBody.decisions });
    }
    if (history.status === 200 && chainOk) {
      const nextTotal = history.body?.total ?? 0;
      if (nextTotal === 0 && pageOffset !== 0) {
        setOffset(0);
        return;
      }
      if (nextTotal > 0 && pageOffset >= nextTotal) {
        const clamped = Math.floor((nextTotal - 1) / PAGE_SIZE) * PAGE_SIZE;
        if (clamped !== pageOffset) {
          setOffset(clamped);
          return;
        }
      }
      setEntries(history.body?.entries ?? []);
      setTotal(nextTotal);
      setError("");
    } else {
      setEntries([]);
      setTotal(0);
      if (withChain && !chainOk) setChain(null);
      const failed = history.status !== 200 ? history.status : (status?.status ?? 0);
      if (failed === 401) {
        setView("login");
        setError("");
      } else {
        setError(failed === 0 ? "Gateway unreachable" : "Logs fetch failed");
      }
    }
    setLoading(false);
  }

  // fetch on mount, on page change and on applied filters — refresh is the operator's button, never a poll
  useEffect(() => {
    const first = !mounted.current;
    mounted.current = true;
    load(first, query, offset);
  }, [offset, query]);

  function applyQuery(next: string) {
    if (next === query && offset === 0) {
      load(false, next, 0);
      return;
    }
    setQuery(next);
    if (offset !== 0) setOffset(0);
  }

  function applyFilters() {
    applyQuery(buildQuery(draft));
  }

  function resetFilters() {
    setDraft(EMPTY_FILTERS);
    applyQuery("");
  }

  const cmdCount = entries.filter((e) => e.kind === "command").length;
  const decisionCount = entries.length - cmdCount;

  return (
    <section className="panel" aria-label="Logs">
      <div className="panel-head">
        <h2 className="panel-title" id="logs-caption">
          Logs
        </h2>
        <span className="shell-meta panel-sub" role="status">
          {error
            ? "Hash chain · —"
            : `Hash chain · showing ${entries.length ? offset + 1 : 0}–${
                entries.length ? offset + entries.length : 0
              } of ${total} · ${cmdCount} command(s), ${decisionCount} decision(s) on this page`}
        </span>
      </div>
      <search aria-label="Logs filters">
        <form
          className="log-filters"
          onSubmit={(e) => {
            e.preventDefault();
            applyFilters();
          }}
        >
          <div className="field">
            <label htmlFor="logs-agent">Agent</label>
            <select
              id="logs-agent"
              value={draft.agent}
              onChange={(e) => setDraft({ ...draft, agent: e.target.value })}
            >
              <option value="">All</option>
              {agentOptions.map((name) => (
                <option key={name} value={name}>{name}</option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="logs-host">Host</label>
            <select
              id="logs-host"
              value={draft.host}
              onChange={(e) => setDraft({ ...draft, host: e.target.value })}
            >
              <option value="">All</option>
              {hostOptions.map((host) => (
                <option key={host} value={host}>{host}</option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="logs-pattern">Pattern</label>
            <input
              id="logs-pattern"
              type="text"
              value={draft.pattern}
              onChange={(e) => setDraft({ ...draft, pattern: e.target.value })}
            />
          </div>
          <div className="field">
            <label htmlFor="logs-level">Level</label>
            <select
              id="logs-level"
              value={draft.level}
              onChange={(e) => setDraft({ ...draft, level: e.target.value })}
            >
              <option value="">All</option>
              <option value="LSafe">LSafe</option>
              <option value="LReview">LReview</option>
              <option value="LDanger">LDanger</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="logs-from">From</label>
            <input
              id="logs-from"
              type="date"
              value={draft.from}
              onChange={(e) => setDraft({ ...draft, from: e.target.value })}
            />
          </div>
          <div className="field">
            <label htmlFor="logs-to">To</label>
            <input
              id="logs-to"
              type="date"
              value={draft.to}
              onChange={(e) => setDraft({ ...draft, to: e.target.value })}
            />
          </div>
          <div className="row-actions">
            <button type="submit" className="icon-btn" disabled={loading}>
              Apply
            </button>
            <button type="button" className="icon-btn" onClick={resetFilters} disabled={loading}>
              Reset
            </button>
          </div>
        </form>
      </search>
      {/* live region stays mounted: a region that is shown rather than changed is not announced reliably */}
      <div className="table-wrap" role="region" tabIndex={0} aria-labelledby="logs-caption" aria-live="polite">
        {error && <p className="error">{error}</p>}
        <table>
          <thead>
            <tr>
              <th scope="col">Kind</th>
              <th scope="col">When</th>
              <th scope="col">Agent</th>
              <th scope="col">Host</th>
              <th scope="col">Level</th>
              <th scope="col">Detail</th>
            </tr>
          </thead>
          <tbody>
            {entries.length === 0 && !error && (
              <tr>
                <td className="empty-row" colSpan={6}>No journal entries</td>
              </tr>
            )}
            {entries.map((row, i) => (
              <tr key={`${row.kind}-${row.ts}-${i}`}>
                <td>
                  <code className="cmd">{row.kind}</code>
                </td>
                <td className="age-cell">
                  <span className="created">{formatDateTime(row.ts, timeFormat)}</span>
                </td>
                <td>
                  <code className="cmd">{row.agent}</code>
                </td>
                <td>
                  <code className="cmd">{row.target_host}</code>
                </td>
                <td>
                  <span className={`level-badge ${LEVEL_CLS[row.level] ?? "review"}`}>{row.level}</span>
                </td>
                <td className="cmd-cell">
                  <code className="cmd" title={detail(row)}>{detail(row)}</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <h3 id="chain-caption">Chain integrity</h3>
      {/* live region stays mounted, same stance as the timeline table */}
      <div className="table-wrap" role="region" tabIndex={0} aria-labelledby="chain-caption" aria-live="polite">
        <table>
          <thead>
            <tr>
              <th scope="col">Chain</th>
              <th scope="col">Status</th>
              <th scope="col">Rows</th>
              <th scope="col">Break at</th>
              <th scope="col">Reason</th>
            </tr>
          </thead>
          <tbody>
            {chain ? (
              <>
                <tr>
                  <th scope="row">commands</th>
                  <ChainRow chain={chain.commands} />
                </tr>
                <tr>
                  <th scope="row">decisions</th>
                  <ChainRow chain={chain.decisions} />
                </tr>
              </>
            ) : (
              <tr>
                <td className="empty-row" colSpan={5}>{error ? "—" : "No chain data"}</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      <div className="row-actions">
        <button
          type="button"
          className="icon-btn"
          onClick={() => setOffset((o) => Math.max(0, o - PAGE_SIZE))}
          disabled={loading || offset === 0}
        >
          Prev
        </button>
        <button
          type="button"
          className="icon-btn"
          onClick={() => load(true, query, offset)}
          disabled={loading}
        >
          {loading ? "Loading…" : "Refresh"}
        </button>
        <button
          type="button"
          className="icon-btn"
          onClick={() => setOffset((o) => o + PAGE_SIZE)}
          disabled={loading || offset + PAGE_SIZE >= total}
        >
          Next
        </button>
      </div>
    </section>
  );
}
