import { create } from "zustand";
import { persist } from "zustand/middleware";

export const POLL_INTERVALS = [5, 10, 15, 30] as const;
export type SortDefault = "danger" | "age" | "expiry";
export type Theme = "system" | "light" | "dark";
export type TimeFormat = "system" | "12h" | "24h";

export interface Prefs {
  theme: Theme;
  timeFormat: TimeFormat;
  pollInterval: number;
  sortDefault: SortDefault;
  newPendingBanner: boolean;
  showSessionInfo: boolean;
  notifyNewPending: boolean;
  showFullCommand: boolean;
  showDebugInfo: boolean;
}

const DEFAULT_PREFS: Prefs = {
  theme: "dark",
  timeFormat: "system",
  pollInterval: 10,
  sortDefault: "danger",
  newPendingBanner: true,
  showSessionInfo: true,
  notifyNewPending: false,
  showFullCommand: false,
  showDebugInfo: false,
};

interface Preferences extends Prefs {
  setPref: (patch: Partial<Prefs>) => void;
  resetPreferences: () => void;
}

export const usePreferences = create<Preferences>()(
  persist(
    (set) => ({
      ...DEFAULT_PREFS,
      setPref: (patch) => set(patch),
      resetPreferences: () => set({ ...DEFAULT_PREFS }),
    }),
    { name: "agentgate-preferences" },
  ),
);
