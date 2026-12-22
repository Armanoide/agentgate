import { useCallback, useEffect } from "react";
import { api, jsonPost } from "./lib/api";
import AuthForm from "./modules/auth/components/AuthForm";
import { useSession } from "./modules/auth/stores/session";
import AppShell from "./AppShell";
import { useTheme } from "./lib/theme";
import { useQueue } from "./modules/queue/stores/queue";

export default function App() {
  const view = useSession((s) => s.view);
  const username = useSession((s) => s.username);
  const error = useSession((s) => s.error);
  const setView = useSession((s) => s.setView);
  const setUsername = useSession((s) => s.setUsername);
  const setRegistrationOpen = useSession((s) => s.setRegistrationOpen);
  const setError = useSession((s) => s.setError);
  const setQueue = useQueue((s) => s.setQueue);
  const setDenyingId = useQueue((s) => s.setDenyingId);
  const setDenyReason = useQueue((s) => s.setDenyReason);
  const setDecidingId = useQueue((s) => s.setDecidingId);

  useTheme();

  useEffect(() => {
    api("console/session").then(({ status, body }) => {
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
      api("console/bootstrap").then(({ status, body }) =>
        setRegistrationOpen(status === 200 && body?.open === true),
      );
    }
  }, [view]);

  const pollQueue = useCallback(
    () =>
      api("console/queue").then(({ status, body }) => {
        if (status === 401) setView("login");
        else if (status === 200) setQueue(body?.requests ?? []);
        else setError("Queue refresh failed — is the gateway up?");
      }),
    // zustand actions keep their identity across renders — nothing else is captured
    [],
  );

  const decide = async (id: string, kind: "approve" | "deny", reason?: string) => {
    setDecidingId(id);
    const { status, body } = await api("console/decide", jsonPost({ id, kind, reason }));
    setDecidingId(null);
    if (status === 401) {
      setView("login");
      return;
    }
    if (status !== 200) {
      setError(body?.error ?? "Request failed");
      return;
    }
    // granted/denied close the row — anything else tells the operator why
    setError(body?.statut === "granted" || body?.statut === "denied" ? "" : body?.raison ?? "");
    setDenyingId(null);
    setDenyReason("");
    pollQueue();
  };

  if (view === "loading") {
    return (
      <main>
        <div>
          <h1>AgentGate</h1>
        </div>
      </main>
    );
  }

  if (view === "shell") {
    return <AppShell username={username} error={error} onDecide={decide} pollQueue={pollQueue} />;
  }

  return <AuthForm signup={view === "signup"} />;
}
