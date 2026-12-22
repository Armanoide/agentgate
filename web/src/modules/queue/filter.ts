import type { SortDefault } from "../settings/stores/preferences";
import type { QueueRow } from "./types";

export type LevelFilter = "all" | "LSafe" | "LReview" | "LDanger";
export type SortKey = "agent" | "command" | "risk" | "age";
export type SortDir = "asc" | "desc";
export interface SortState {
  key: SortKey;
  dir: SortDir;
}

const LEVEL_RANK: Record<string, number> = { LDanger: 0, LReview: 1, LSafe: 2 };
const rank = (row: QueueRow) => LEVEL_RANK[row.level] ?? 2;

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

export function filterRows(rows: QueueRow[], search: string, level: LevelFilter): QueueRow[] {
  const q = search.trim().toLowerCase();
  return rows.filter((row) => {
    if (level !== "all" && row.level !== level) return false;
    if (!q) return true;
    return (
      row.agent.toLowerCase().includes(q) ||
      row.command_raw.toLowerCase().includes(q) ||
      row.target_host.toLowerCase().includes(q)
    );
  });
}

export function sortRows(rows: QueueRow[], sortDefault: SortDefault): QueueRow[] {
  if (sortDefault === "expiry") return [...rows].sort((a, b) => a.expires_at - b.expires_at);
  return sortBy(rows, { key: sortDefault === "age" ? "age" : "risk", dir: "asc" });
}

function compareAge(a: QueueRow, b: QueueRow, dir: SortDir): number {
  if (a.created_at === null && b.created_at === null) return 0;
  if (a.created_at === null) return 1;
  if (b.created_at === null) return -1;
  return dir === "asc" ? a.created_at - b.created_at : b.created_at - a.created_at;
}

export function sortBy(rows: QueueRow[], { key, dir }: SortState): QueueRow[] {
  const factor = dir === "asc" ? 1 : -1;
  return [...rows].sort((a, b) => {
    if (key === "risk") return factor * (rank(a) - rank(b)) || compareAge(a, b, "asc");
    if (key === "age") return compareAge(a, b, dir);
    const value = (row: QueueRow) => (key === "agent" ? row.agent : row.command_raw);
    return factor * collator.compare(value(a), value(b));
  });
}
