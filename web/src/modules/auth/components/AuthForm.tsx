import type { SubmitEvent } from "react";
import { api, jsonPost } from "../../../lib/api";
import { useSession } from "../stores/session";

export default function AuthForm({ signup }: { signup: boolean }) {
  const busy = useSession((s) => s.busy);
  const registrationOpen = useSession((s) => s.registrationOpen);
  const error = useSession((s) => s.error);
  const setView = useSession((s) => s.setView);
  const setUsername = useSession((s) => s.setUsername);
  const setBusy = useSession((s) => s.setBusy);
  const setError = useSession((s) => s.setError);
  const reset = useSession((s) => s.reset);

  const submit = async (event: SubmitEvent<HTMLFormElement>, path: string) => {
    event.preventDefault();
    setError("");
    setBusy(true);
    const form = new FormData(event.currentTarget);
    const credentials = {
      username: String(form.get("username") ?? ""),
      password: String(form.get("password") ?? ""),
    };
    const { status, body } = await api(path, jsonPost(credentials));
    if (status === 200 || status === 201) {
      setUsername(credentials.username);
      setView("shell");
    } else if (status === 403) {
      setError("Registration closed");
    } else if (status === 401) {
      setError("Invalid username or password");
    } else {
      setError(body?.error ?? "Request failed");
    }
    setBusy(false);
  };

  return (
    <main>
      <div className="login-wrap">
        <form className="login-card" onSubmit={(e) => submit(e, signup ? "console/signup" : "console/login")}>
          <div className="login-head">
            <h1 className="login-title">AgentGate</h1>
            {__BUILD_ENV__ !== "" && <span className="mono muted">{__BUILD_ENV__.toLowerCase()}</span>}
          </div>
          {signup && registrationOpen && (
            <div className="info-box">First operator — create the account.</div>
          )}
          {/* live region stays mounted: a region that is shown rather than changed is not announced reliably */}
          <p role="status" className={error ? "err-box" : undefined}>
            {error}
          </p>
          <div className="field">
            <label htmlFor="username">Operator handle</label>
            <input
              id="username"
              name="username"
              type="text"
              autoComplete="username"
              autoCapitalize="none"
              spellCheck={false}
              enterKeyHint="next"
              autoFocus
              required
            />
          </div>
          <div className="field">
            <label htmlFor="password">Password</label>
            <input
              id="password"
              name="password"
              type="password"
              autoComplete={signup ? "new-password" : "current-password"}
              enterKeyHint="done"
              minLength={signup ? 8 : undefined}
              required
            />
            {signup && <span className="hint">Eight or more characters.</span>}
          </div>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {signup ? "Create account" : "Connect session"}
          </button>
          {signup ? (
            <p className="auth-switch">
              Already registered?{" "}
              <a href="/" onClick={(e) => { e.preventDefault(); reset(); }}>
                Sign in
              </a>
            </p>
          ) : (
            registrationOpen && (
              <p className="auth-switch">
                First operator —{" "}
                <a href="/" onClick={(e) => { e.preventDefault(); reset(); setView("signup"); }}>
                  create account
                </a>
              </p>
            )
          )}
        </form>
      </div>
    </main>
  );
}
