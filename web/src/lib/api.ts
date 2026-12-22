import ky from "ky";
import type { AgentRow } from "../modules/agents/types";
import type { ChainStatus, HistoryEntry } from "../modules/audit/types";
import type { GrantRow } from "../modules/grants/types";
import type { QueueRow } from "../modules/queue/types";

export interface ApiInit {
  method?: "GET" | "POST";
  json?: unknown;
}

export interface ApiResponse {
  status: number;
  // the gateway answers JSON on every console route; unknown shapes stay null
  body: {
    username?: string;
    open?: boolean;
    error?: string;
    code?: string;
    statut?: string;
    raison?: string;
    level?: string;
    family?: string;
    requests?: QueueRow[];
    grants?: GrantRow[];
    agents?: AgentRow[];
    version?: string;
    uptime_sec?: number;
    queue_depth?: number | null;
    dependencies?: Record<string, string>;
    entries?: HistoryEntry[];
    total?: number;
    commands?: ChainStatus;
    decisions?: ChainStatus;
    sessions?: { created_at: number; current: boolean }[];
  } | null;
}

// mono-origin SPA: one shared instance, call sites pass paths relative to /api/;
// decide/login branch on 401/403/400/500 — ky must not throw on them
const apiClient = ky.create({ prefix: "/api/", throwHttpErrors: false });

export async function api(path: string, init?: ApiInit): Promise<ApiResponse> {
  try {
    const res = await apiClient(path, {
      method: init?.method ?? "GET",
      ...(init?.json !== undefined ? { json: init.json } : {}),
    });
    let body: ApiResponse["body"] = null;
    try {
      body = await res.json();
    } catch {
      // empty or non-JSON answer — the status is still the verdict
    }
    return { status: res.status, body };
  } catch {
    // no response at all (network down) — status 0, never a thrown promise
    return { status: 0, body: null };
  }
}

export const jsonPost = (payload: object): ApiInit => ({
  method: "POST",
  json: payload,
});
