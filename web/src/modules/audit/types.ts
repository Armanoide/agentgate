// one merged timeline row; per-kind fields stay optional — the wire carries them only for their kind
export interface HistoryEntry {
  kind: "command" | "decision";
  ts: number;
  agent: string;
  target_host: string;
  level: string;
  family: string;
  command_raw?: string | null;
  status?: string | null;
  exit_code?: number | null;
  decision_id?: string | null;
  outcome?: string | null;
  decided_by?: string | null;
  reason?: string | null;
}

export interface ChainStatus {
  status: "ok" | "broken" | "error";
  count: number | null;
  position?: number | null;
  reason?: string | null;
}
