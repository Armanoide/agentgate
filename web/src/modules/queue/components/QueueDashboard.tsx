import { useEffect, useMemo, useRef, useState } from "react";
import { formatCreated, formatRemaining } from "../../../lib/format";
import { usePreferences } from "../../settings/stores/preferences";
import { useQueue } from "../stores/queue";
import { filterRows, sortBy, sortRows, type LevelFilter, type SortKey, type SortState } from "../filter";
import type { QueueRow } from "../types";

interface QueueDashboardProps {
  error: string;
  onDecide: (id: string, kind: "approve" | "deny", reason?: string) => void;
}

// meter is decorative — the L1/L2/L3 label carries the meaning, width derives from the level, never a fake %
const RISK: Record<string, { cls: string; tone: string; label: string }> = {
  LSafe: { cls: "safe", tone: "ok", label: "L1" },
  LReview: { cls: "review", tone: "warn", label: "L2" },
  LDanger: { cls: "danger", tone: "danger", label: "L3" },
};

function SortableHeader({
  label,
  sortKey,
  active,
  onSort,
}: {
  label: string;
  sortKey: SortKey;
  active: SortState | null;
  onSort: (key: SortKey) => void;
}) {
  const ariaSort =
    active?.key === sortKey ? (active.dir === "asc" ? "ascending" : "descending") : undefined;
  return (
    <th scope="col" aria-sort={ariaSort}>
      <button type="button" aria-label={`Sort by ${label}`} onClick={() => onSort(sortKey)}>
        {label}
        <span className="sort-icon" aria-hidden="true" />
      </button>
    </th>
  );
}

export default function QueueDashboard({ error, onDecide }: QueueDashboardProps) {
  const queue = useQueue((s) => s.queue);
  const denyingId = useQueue((s) => s.denyingId);
  const denyReason = useQueue((s) => s.denyReason);
  const decidingId = useQueue((s) => s.decidingId);
  const setDenyingId = useQueue((s) => s.setDenyingId);
  const setDenyReason = useQueue((s) => s.setDenyReason);
  const loaded = useQueue((s) => s.loaded);
  const sortDefault = usePreferences((s) => s.sortDefault);
  const newPendingBanner = usePreferences((s) => s.newPendingBanner);
  const timeFormat = usePreferences((s) => s.timeFormat);
  const notifyNewPending = usePreferences((s) => s.notifyNewPending);
  const showFullCommand = usePreferences((s) => s.showFullCommand);
  const showDebugInfo = usePreferences((s) => s.showDebugInfo);

  const [newCount, setNewCount] = useState(0);
  const prevCount = useRef<number | null>(null);
  const [search, setSearch] = useState("");
  const [level, setLevel] = useState<LevelFilter>("all");
  const [sortOverride, setSortOverride] = useState<SortState | null>(null);

  const defaultSort: SortState | null =
    sortDefault === "expiry"
      ? null
      : { key: sortDefault === "danger" ? "risk" : "age", dir: "asc" };
  const activeSort = sortOverride ?? defaultSort;

  const filtered = useMemo(() => filterRows(queue, search, level), [queue, search, level]);
  const rows = useMemo(
    () => (sortOverride ? sortBy(filtered, sortOverride) : sortRows(filtered, sortDefault)),
    [filtered, sortOverride, sortDefault],
  );

  const handleSort = (key: SortKey) => {
    setSortOverride(
      activeSort?.key === key
        ? { key, dir: activeSort.dir === "asc" ? "desc" : "asc" }
        : { key, dir: "asc" },
    );
  };

  useEffect(() => {
    if (!loaded) return;
    const prev = prevCount.current;
    prevCount.current = queue.length;
    if (prev === null) return; // first data delivery establishes the baseline — existing requests are not "new"
    if (queue.length === 0 || !newPendingBanner) {
      setNewCount(0);
      return;
    }
    const added = queue.length - prev;
    if (added > 0) {
      setNewCount((n) => n + added);
      // native notification only when the tab is hidden — the banner covers the visible case
      if (
        notifyNewPending &&
        typeof Notification !== "undefined" &&
        Notification.permission === "granted" &&
        document.visibilityState === "hidden"
      ) {
        new Notification("AgentGate", { body: `${added} new pending request(s)` });
      }
    } else if (added < 0) {
      setNewCount((n) => Math.max(0, n + added));
    }
  }, [queue.length, loaded, newPendingBanner, notifyNewPending]);

  return (
    <section className="panel" aria-label="Approval queue">
      <div className="panel-head">
        <h2 className="panel-title" id="queue-table-caption">
          Pending approvals
        </h2>
      </div>
      {/* live region stays mounted: a region that is shown rather than changed is not announced reliably */}
      <p role="status" className={error ? "error" : undefined}>
        {error}
      </p>
      <p role="status" className={newCount > 0 ? "banner" : undefined}>
        {newCount > 0 && (
          <>
            {newCount} new pending
            <button type="button" className="banner-dismiss" onClick={() => setNewCount(0)}>
              <span className="sr-only">Dismiss</span>
              <span aria-hidden="true">×</span>
            </button>
          </>
        )}
      </p>
      <search className="filter-bar">
        <label htmlFor="queue-search">Search</label>
        <input
          type="search"
          id="queue-search"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="agent, command, host"
          enterKeyHint="search"
          autoCorrect="off"
          autoCapitalize="none"
          spellCheck={false}
        />
        <label htmlFor="queue-level">Level</label>
        <select
          id="queue-level"
          value={level}
          onChange={(e) => setLevel(e.target.value as LevelFilter)}
        >
          <option value="all">All</option>
          <option value="LSafe">LSafe</option>
          <option value="LReview">LReview</option>
          <option value="LDanger">LDanger</option>
        </select>
      </search>
      <div className="table-wrap" role="region" tabIndex={0} aria-labelledby="queue-table-caption">
        <table>
          <thead>
            <tr>
              <SortableHeader label="Agent" sortKey="agent" active={activeSort} onSort={handleSort} />
              <SortableHeader label="Command" sortKey="command" active={activeSort} onSort={handleSort} />
              <SortableHeader label="Risk" sortKey="risk" active={activeSort} onSort={handleSort} />
              <SortableHeader label="Age" sortKey="age" active={activeSort} onSort={handleSort} />
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 && (
              <tr>
                <td className="empty-row" colSpan={5}>
                  {queue.length === 0 ? "Queue empty" : "No matching requests"}
                </td>
              </tr>
            )}
            {rows.map((row) => {
              const id = row.id;
              const risk = RISK[row.level] ?? { cls: "review", tone: "warn", label: row.level };
              return (
                <tr key={id ?? `${row.agent}-${row.target_host}-${row.expires_at}`}>
                  <th scope="row" className="agent-cell">
                    {row.agent}
                    <span className="host">{row.target_host}</span>
                  </th>
                  <td className="cmd-cell">
                    <code className={showFullCommand ? "cmd full" : "cmd"} title={row.command_raw}>{row.command_raw}</code>
                    {showDebugInfo && (
                      <p className="debug-meta">{row.id === null ? "legacy — decide by CLI" : `id ${row.id}`}</p>
                    )}
                  </td>
                  <td className="risk-cell">
                    <span className="meter-wrap">
                      <span className="meter" aria-hidden="true">
                        <span className={`fill fill-${risk.tone}`} />
                      </span>
                      <span className={`level-badge ${risk.cls}`}>{risk.label}</span>
                    </span>
                  </td>
                  <td className="age-cell">
                    <span className="created">{row.created_at !== null ? formatCreated(row.created_at, timeFormat) : "—"}</span>
                    <span className="remaining"><span className="sr-only">expires in </span>{formatRemaining(row.expires_at)}</span>
                  </td>
                  <td>
                    {id ? (
                      <div className="row-actions">
                        <button
                          type="button"
                          className="approve"
                          disabled={decidingId === id}
                          onClick={() => onDecide(id, "approve")}
                        >
                          Approve
                        </button>
                        {denyingId === id ? (
                          <form
                            className="deny-form"
                            onSubmit={(e) => {
                              e.preventDefault();
                              onDecide(id, "deny", denyReason.trim());
                            }}
                          >
                            <label htmlFor={`reason-${id}`} className="sr-only">
                              Reason for denial
                            </label>
                            <input
                              type="text"
                              id={`reason-${id}`}
                              value={denyReason}
                              onChange={(e) => setDenyReason(e.target.value)}
                              placeholder="Reason"
                              enterKeyHint="done"
                              autoFocus
                            />
                            <button
                              type="submit"
                              className="deny-confirm"
                              disabled={!denyReason.trim() || decidingId === id}
                            >
                              Confirm denial
                            </button>
                            <button
                              type="button"
                              className="deny-cancel"
                              onClick={() => { setDenyingId(null); setDenyReason(""); }}
                            >
                              Cancel
                            </button>
                          </form>
                        ) : (
                          <button
                            type="button"
                            className="deny"
                            disabled={decidingId === id}
                            onClick={() => { setDenyingId(id); setDenyReason(""); }}
                          >
                            Deny
                          </button>
                        )}
                      </div>
                    ) : (
                      <span className="hint">legacy request — decide by CLI</span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}
