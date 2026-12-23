import type { SubmitEvent } from "react";
import { formatDateTime } from "../../../lib/format";
import type { TimeFormat } from "../stores/preferences";

interface Props {
  username: string;
  sessions: { created_at: number; current: boolean }[];
  timeFormat: TimeFormat;
  passwordError: string;
  passwordStatus: string;
  passwordBusy: boolean;
  invalidCurrent: boolean;
  logoutError: string;
  logoutBusy: boolean;
  onChangePassword: (event: SubmitEvent<HTMLFormElement>) => Promise<void>;
  onLogoutAll: () => Promise<void>;
  onEditCurrentPassword: () => void;
}

export default function AccountSection({
  username,
  sessions,
  timeFormat,
  passwordError,
  passwordStatus,
  passwordBusy,
  invalidCurrent,
  logoutError,
  logoutBusy,
  onChangePassword,
  onLogoutAll,
  onEditCurrentPassword,
}: Props) {
  return (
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

      <form className="account-form" aria-labelledby="account-password-title" onSubmit={onChangePassword}>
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
            onChange={onEditCurrentPassword}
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
        <button type="button" className="btn btn-danger" onClick={onLogoutAll} disabled={logoutBusy}>
          Log out all
        </button>
      </div>
      <p role="status" className={logoutError ? "err-box" : undefined}>
        {logoutError}
      </p>
    </div>
  );
}
