import { POLL_INTERVALS } from "../stores/preferences";
import type { Prefs, SortDefault } from "../stores/preferences";

const SORT_LABELS: Record<SortDefault, string> = {
  danger: "Risk first",
  age: "Oldest first",
  expiry: "Expiring soonest",
};

interface Props {
  pollInterval: number;
  notifyNewPending: boolean;
  sortDefault: SortDefault;
  newPendingBanner: boolean;
  showSessionInfo: boolean;
  showDebugInfo: boolean;
  setPref: (patch: Partial<Prefs>) => void;
}

export default function QueueSection({
  pollInterval,
  notifyNewPending,
  sortDefault,
  newPendingBanner,
  showSessionInfo,
  showDebugInfo,
  setPref,
}: Props) {
  return (
    <div className="settings-grid">
      <h3 className="settings-subheading">Queue</h3>

      <div className="s-row">
        <div>
          <label htmlFor="pref-poll" className="s-name">Fallback poll interval</label>
          <div className="s-hint">Used only if the stream drops</div>
        </div>
        <select
          id="pref-poll"
          value={pollInterval}
          onChange={(e) => setPref({ pollInterval: Number(e.target.value) })}
        >
          {POLL_INTERVALS.map((s) => (
            <option key={s} value={s}>{s} s</option>
          ))}
        </select>
      </div>

      <div className="s-row">
        <div>
          <label htmlFor="pref-notify" className="s-name">Notify new pending (background tab)</label>
          <div className="s-hint">Native browser notification — requires Chrome/Safari permission</div>
        </div>
        <span className="switch">
          <input
            id="pref-notify"
            type="checkbox"
            role="switch"
            className="switch-input"
            checked={notifyNewPending}
            onChange={async (e) => {
              // permission is requested on the user gesture only — never at mount
              if (e.target.checked) {
                if (typeof Notification === "undefined") {
                  setPref({ notifyNewPending: false });
                  return;
                }
                const perm = await Notification.requestPermission();
                setPref({ notifyNewPending: perm === "granted" });
              } else {
                setPref({ notifyNewPending: false });
              }
            }}
          />
          <span className="switch-track" aria-hidden="true" />
        </span>
      </div>

      <div className="s-row">
        <div>
          <label htmlFor="pref-sort" className="s-name">Queue sort</label>
          <div className="s-hint">Order of the approval queue</div>
        </div>
        <select
          id="pref-sort"
          value={sortDefault}
          onChange={(e) => setPref({ sortDefault: e.target.value as SortDefault })}
        >
          {(Object.entries(SORT_LABELS) as [SortDefault, string][]).map(([value, label]) => (
            <option key={value} value={value}>{label}</option>
          ))}
        </select>
      </div>

      <div className="s-row">
        <div>
          <label htmlFor="pref-banner" className="s-name">Announce new pending requests</label>
          <div className="s-hint">Banner on the queue panel</div>
        </div>
        <span className="switch">
          <input
            id="pref-banner"
            type="checkbox"
            role="switch"
            className="switch-input"
            checked={newPendingBanner}
            onChange={(e) => setPref({ newPendingBanner: e.target.checked })}
          />
          <span className="switch-track" aria-hidden="true" />
        </span>
      </div>

      <div className="s-row">
        <div>
          <label htmlFor="pref-session" className="s-name">Show session info</label>
          <div className="s-hint">Operator name in the header</div>
        </div>
        <span className="switch">
          <input
            id="pref-session"
            type="checkbox"
            role="switch"
            className="switch-input"
            checked={showSessionInfo}
            onChange={(e) => setPref({ showSessionInfo: e.target.checked })}
          />
          <span className="switch-track" aria-hidden="true" />
        </span>
      </div>

      <div className="s-row">
        <div>
          <label htmlFor="pref-debug" className="s-name">Show raw payload details</label>
          <div className="s-hint">Request id and extras on queue rows</div>
        </div>
        <span className="switch">
          <input
            id="pref-debug"
            type="checkbox"
            role="switch"
            className="switch-input"
            checked={showDebugInfo}
            onChange={(e) => setPref({ showDebugInfo: e.target.checked })}
          />
          <span className="switch-track" aria-hidden="true" />
        </span>
      </div>
    </div>
  );
}
