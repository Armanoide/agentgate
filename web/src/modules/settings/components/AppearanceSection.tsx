import type { Prefs, Theme, TimeFormat } from "../stores/preferences";

interface Props {
  theme: Theme;
  timeFormat: TimeFormat;
  showFullCommand: boolean;
  setPref: (patch: Partial<Prefs>) => void;
  resetPreferences: () => void;
}

export default function AppearanceSection({
  theme,
  timeFormat,
  showFullCommand,
  setPref,
  resetPreferences,
}: Props) {
  return (
    <div className="settings-grid">
      <h3 className="settings-subheading">Appearance</h3>

      <div className="s-row">
        <div>
          <label htmlFor="pref-theme" className="s-name">Theme</label>
          <div className="s-hint">System, light or dark surface</div>
        </div>
        <select
          id="pref-theme"
          value={theme}
          onChange={(e) => setPref({ theme: e.target.value as Theme })}
        >
          <option value="system">System</option>
          <option value="light">Light</option>
          <option value="dark">Dark</option>
        </select>
      </div>

      <div className="s-row">
        <div>
          <label htmlFor="pref-time-format" className="s-name">Time format</label>
          <div className="s-hint">System clock, 12 h or 24 h</div>
        </div>
        <select
          id="pref-time-format"
          value={timeFormat}
          onChange={(e) => setPref({ timeFormat: e.target.value as TimeFormat })}
        >
          <option value="system">System</option>
          <option value="12h">12 h</option>
          <option value="24h">24 h</option>
        </select>
      </div>

      <div className="s-row">
        <div>
          <label htmlFor="pref-full-command" className="s-name">Show full command (wrap)</label>
          <div className="s-hint">Wrap long commands instead of ellipsis</div>
        </div>
        <span className="switch">
          <input
            id="pref-full-command"
            type="checkbox"
            role="switch"
            className="switch-input"
            checked={showFullCommand}
            onChange={(e) => setPref({ showFullCommand: e.target.checked })}
          />
          <span className="switch-track" aria-hidden="true" />
        </span>
      </div>

      <div className="s-row">
        <div>
          <span className="s-name">Reset all preferences</span>
          <div className="s-hint" id="pref-reset-hint">
            Clears every local setting on this browser, values return to default
          </div>
        </div>
        <button
          type="button"
          className="btn btn-danger"
          onClick={resetPreferences}
          aria-describedby="pref-reset-hint"
        >
          Reset all preferences
        </button>
      </div>
    </div>
  );
}
