import { useEffect } from "react";
import { usePreferences } from "../modules/settings/stores/preferences";
import type { Prefs, Theme } from "../modules/settings/stores/preferences";

// keep the theme class live: instant apply, follow the OS while "system", follow other tabs via storage
export function useTheme(): void {
  const theme = usePreferences((s) => s.theme);

  useEffect(() => {
    const mq = matchMedia("(prefers-color-scheme: dark)");
    const apply = (preference: Theme) => {
      const resolved = preference === "system" ? (mq.matches ? "dark" : "light") : preference;
      document.documentElement.classList.toggle("dark", resolved === "dark");
    };
    apply(theme);
    const onSystem = () => {
      if (theme === "system") apply(theme);
    };
    // cross-tab: localStorage is the source of truth — writing the store would
    // bounce the write back through persist, so only sync when the state differs
    const onStorage = (e: StorageEvent) => {
      if (e.key !== "agentgate-preferences") return;
      try {
        const parsed = JSON.parse(e.newValue ?? "") as { state?: Partial<Prefs> };
        const state = parsed?.state ?? {};
        const current = usePreferences.getState() as unknown as Record<string, unknown>;
        const differs = Object.entries(state).some(([k, v]) => current[k] !== v);
        if (differs) {
          usePreferences.setState(state);
        }
        apply((state as { theme?: Theme }).theme ?? "dark");
      } catch {
        // unreadable storage — dark is the house default
        apply("dark");
      }
    };
    mq.addEventListener("change", onSystem);
    window.addEventListener("storage", onStorage);
    return () => {
      mq.removeEventListener("change", onSystem);
      window.removeEventListener("storage", onStorage);
    };
  }, [theme]);
}
