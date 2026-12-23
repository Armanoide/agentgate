import { useEffect, useState, type SubmitEvent } from "react";
import { api, jsonPost } from "../../../lib/api";
import { useSession } from "../../auth/stores/session";
import { useQueue } from "../../queue/stores/queue";
import { usePreferences } from "../stores/preferences";
import AccountSection from "./AccountSection";
import AppearanceSection from "./AppearanceSection";
import BackendSection from "./BackendSection";
import QueueSection from "./QueueSection";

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

  const editCurrentPassword = () => {
    if (invalidCurrent) {
      setInvalidCurrent(false);
      setPasswordError("");
    }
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
            <AppearanceSection
              theme={theme}
              timeFormat={timeFormat}
              showFullCommand={showFullCommand}
              setPref={setPref}
              resetPreferences={resetPreferences}
            />
          )}

          {section === "queue" && (
            <QueueSection
              pollInterval={pollInterval}
              notifyNewPending={notifyNewPending}
              sortDefault={sortDefault}
              newPendingBanner={newPendingBanner}
              showSessionInfo={showSessionInfo}
              showDebugInfo={showDebugInfo}
              setPref={setPref}
            />
          )}

          {section === "account" && (
            <AccountSection
              username={username}
              sessions={sessions}
              timeFormat={timeFormat}
              passwordError={passwordError}
              passwordStatus={passwordStatus}
              passwordBusy={passwordBusy}
              invalidCurrent={invalidCurrent}
              logoutError={logoutError}
              logoutBusy={logoutBusy}
              onChangePassword={changePassword}
              onLogoutAll={logoutAll}
              onEditCurrentPassword={editCurrentPassword}
            />
          )}

          {section === "backend" && (
            <BackendSection transport={transport} />
          )}
        </div>
      </div>
    </section>
  );
}
