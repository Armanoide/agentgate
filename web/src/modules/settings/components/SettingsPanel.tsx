import { useEffect, useState, type SubmitEvent } from "react";
import { api, jsonPost } from "../../../lib/api";
import { formatDateTime } from "../../../lib/format";
import { useSession } from "../../auth/stores/session";
import { useQueue } from "../../queue/stores/queue";
import StatusDashboard from "../../status/components/StatusDashboard";
import { POLL_INTERVALS, usePreferences } from "../stores/preferences";
import type { SortDefault, Theme, TimeFormat } from "../stores/preferences";

const SORT_LABELS: Record<SortDefault, string> = {
  danger: "Risk first",
  age: "Oldest first",
  expiry: "Expiring soonest",
};

const SECTIONS = [
  ["appearance", "Appearance"],
  ["queue", "Queue"],
  ["account", "Account"],
  ["backend", "Backend"],
] as const;

type SettingsSection = (typeof SECTIONS)[number][0];

export default function SettingsPanel() {
  const theme = usePreferences((s) => s.theme);
  const timeFormat = usePreferences((s) => s.timeFormat);
  const pollInterval = usePreferences((s) => s.pollInterval);
  const sortDefault = usePreferences((s) => s.sortDefault);
  const newPendingBanner = usePreferences((s) => s.newPendingBanner);
  const showSessionInfo = usePreferences((s) => s.showSessionInfo);
  const notifyNewPending = usePreferences((s) => s.notifyNewPending);
  const showFullCommand = usePreferences((s) => s.showFullCommand);
  const showDebugInfo = usePreferences((s) => s.showDebugInfo);
  const setPref = usePreferences((s) => s.setPref);
  const transport = useQueue((s) => s.transport);
  const resetPreferences = usePreferences((s) => s.resetPreferences);
  const username = useSession((s) => s.username);
  const resetSession = useSession((s) => s.reset);
  const resetQueue = useQueue((s) => s.reset);
  const [section, setSection] = useState<SettingsSection>("appearance");
  const [sessions, setSessions] = useState<{ created_at: number; current: boolean }[]>([]);
  const [passwordError, setPasswordError] = useState("");
  const [passwordStatus, setPasswordStatus] = useState("");
  const [passwordBusy, setPasswordBusy] = useState(false);
  const [invalidCurrent, setInvalidCurrent] = useState(false);
  const [logoutError, setLogoutError] = useState("");
  const [logoutBusy, setLogoutBusy] = useState(false);

  const loadSessions = () =>
    api("console/sessions").then(({ status, body }) => {
      if (status === 200) setSessions(body?.sessions ?? []);
      else if (status === 401) resetSession();
    });

  useEffect(() => {
    loadSessions();
  }, []);

  const changePassword = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    setPasswordError("");
    setPasswordStatus("");
    setInvalidCurrent(false);
    setPasswordBusy(true);
    const data = new FormData(form);
    const payload = {
      current_password: String(data.get("current_password") ?? ""),
      new_password: String(data.get("new_password") ?? ""),
    };
    const { status, body } = await api("console/password", jsonPost(payload));
    if (status === 200) {
      setPasswordStatus("Password changed — other sessions were signed out.");
      form.reset();
      loadSessions();
    } else if (status === 401) {
      resetSession();
    } else {
      setPasswordError(body?.error ?? "Request failed");
      setInvalidCurrent(body?.code === "invalid_current_password");
    }
    setPasswordBusy(false);
  };

  const logoutAll = async () => {
    setLogoutError("");
    setLogoutBusy(true);
    const { status, body } = await api("console/logout-all", { method: "POST" });
    if (status === 200 || status === 401) {
      resetQueue();
      resetSession();
    } else {
      setLogoutError(body?.error ?? "Request failed");
    }
    setLogoutBusy(false);
  };

  return (
    <section className="panel" aria-label="Settings">
      <div className="panel-head">
        <h2 className="panel-title">Settings</h2>
      </div>

      <div className="settings-layout">
        <nav className="settings-nav" aria-label="Settings sections">
          {SECTIONS.map(([id, label]) => (
            <button
              key={id}
              type="button"
              aria-current={section === id ? "true" : undefined}
              onClick={() => setSection(id)}
            >
              {label}
            </button>
          ))}
        </nav>

        <div className="settings-content">
          {section === "appearance" && (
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
          )}

          {section === "queue" && (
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
          )}

          {section === "account" && (
            <div className="settings-grid">
              <h3 className="settings-subheading">Account</h3>

              <div className="inspector">
                <div className="inspector-row">
                  <span>Operator</span>
                  <code>{username}</code>
                </div>
                <div className="inspector-row">
                  <span>Sessions</span>
                  <code>{sessions.length}</code>
                </div>
                {sessions.map((s, i) => (
                  <div className="inspector-row" key={`${s.created_at}-${i}`}>
                    <span>{s.created_at === 0 ? "Unknown" : formatDateTime(s.created_at, timeFormat)}</span>
                    <code>{s.current ? "current" : "other"}</code>
                  </div>
                ))}
              </div>

              <form className="account-form" aria-labelledby="account-password-title" onSubmit={changePassword}>
                <h4 id="account-password-title" className="s-name">Change password</h4>
                {/* live region stays mounted: a region that is shown rather than changed is not announced reliably */}
                <p role="status" className={passwordError ? "err-box" : passwordStatus ? "info-box" : undefined}>
                  {passwordError || passwordStatus}
                </p>
                <div className="field">
                  <label htmlFor="account-current-password">Current password</label>
                  <input
                    id="account-current-password"
                    name="current_password"
                    type="password"
                    autoComplete="current-password"
                    aria-invalid={invalidCurrent ? true : undefined}
                    onChange={() => {
                      if (invalidCurrent) {
                        setInvalidCurrent(false);
                        setPasswordError("");
                      }
                    }}
                    required
                  />
                </div>
                <div className="field">
                  <label htmlFor="account-new-password">New password</label>
                  <input
                    id="account-new-password"
                    name="new_password"
                    type="password"
                    autoComplete="new-password"
                    aria-describedby="account-new-password-hint"
                    minLength={8}
                    maxLength={128}
                    required
                  />
                  <span id="account-new-password-hint" className="hint">
                    Eight or more characters.
                  </span>
                </div>
                <button type="submit" className="btn btn-primary" disabled={passwordBusy}>
                  Change password
                </button>
              </form>

              <div className="s-row">
                <div>
                  <span className="s-name">Log out all sessions</span>
                  <div className="s-hint">Revokes every console session, including this one</div>
                </div>
                <button type="button" className="btn btn-danger" onClick={logoutAll} disabled={logoutBusy}>
                  Log out all
                </button>
              </div>
              <p role="status" className={logoutError ? "err-box" : undefined}>
                {logoutError}
              </p>
            </div>
          )}

          {section === "backend" && (
            <div className="settings-grid">
              <h3 className="settings-subheading">Backend</h3>

              <div className="inspector">
                <div className="inspector-row">
                  <span>API</span>
                  <code>/api/console</code>
                </div>
                <div className="inspector-row">
                  <span>Build</span>
                  <code>{__BUILD_COMMIT__}</code>
                </div>
                <div className="inspector-row">
                  <span>Transport</span>
                  <code>{transport.toUpperCase()}</code>
                </div>
                <p className="hint">read-only — not editable</p>
              </div>

              <StatusDashboard />
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
