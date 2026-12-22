export interface QueueRow {
  // legacy requests have no id — they are listed but cannot be decided by click
  id: string | null;
  agent: string;
  command_raw: string;
  target_host: string;
  level: string;
  created_at: number | null;
  expires_at: number;
}
