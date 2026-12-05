import { FormEvent, useEffect, useState } from "react";

type View = "loading" | "shell" | "login" | "signup";

interface ApiResponse {
  status: number;
  // the gateway answers JSON on every console route; unknown shapes stay null
  body: { username?: string; open?: boolean; error?: string } | null;
}

async function api(path: string, init?: RequestInit): Promise<ApiResponse> {
  try {
    const res = await fetch(path, init);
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

const jsonPost = (payload: object): RequestInit => ({
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(payload),
});

export default function App() {
  const [view, setView] = useState<View>("loading");
  const [username, setUsername] = useState("");
  const [registrationOpen, setRegistrationOpen] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api("/console/session").then(({ status, body }) => {
      if (status === 200 && body?.username) {
        setUsername(body.username);
        setView("shell");
      } else {
        setView("login");
      }
    });
  }, []);

  useEffect(() => {
    if (view === "login" || view === "signup") {
      api("/console/bootstrap").then(({ status, body }) =>
        setRegistrationOpen(status === 200 && body?.open === true),
      );
    }
  }, [view]);

  const submit = async (event: FormEvent<HTMLFormElement>, path: string) => {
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

  const logout = async () => {
    await api("/console/logout", { method: "POST" });
    setUsername("");
    setError("");
    setView("login");
  };

  if (view === "loading") {
    return (
      <main>
        <div className="card">
          <h1>AgentGate</h1>
        </div>
      </main>
    );
  }

  if (view === "shell") {
    return (
      <main>
        <div className="card">
          <h1>AgentGate</h1>
          <p>
            Signed in as <strong>{username}</strong>
          </p>
          <button type="button" className="logout" onClick={logout}>
            Log out
          </button>
        </div>
      </main>
    );
  }

  const signup = view === "signup";
  return (
    <main>
      <div className="card">
        <h1>AgentGate</h1>
        <p className="tagline">Operator console</p>
        {signup && registrationOpen && (
          <p className="notice">First operator — create the account.</p>
        )}
        <form onSubmit={(e) => submit(e, signup ? "/console/signup" : "/console/login")}>
          <div className="field">
            <label htmlFor="username">Username</label>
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
          {/* live region stays mounted: a region that is shown rather than changed is not announced reliably */}
          <p role="status" className={error ? "error" : undefined}>
            {error}
          </p>
          <button type="submit" disabled={busy}>
            {signup ? "Create account" : "Sign in"}
          </button>
        </form>
        {signup ? (
          <p className="switch">
            Already registered?{" "}
            <a href="/" onClick={(e) => { e.preventDefault(); setError(""); setView("login"); }}>
              Sign in
            </a>
          </p>
        ) : (
          registrationOpen && (
            <p className="switch">
              First operator —{" "}
              <a href="/" onClick={(e) => { e.preventDefault(); setError(""); setView("signup"); }}>
                create account
              </a>
            </p>
          )
        )}
      </div>
    </main>
  );
}
