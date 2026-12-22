import { create } from "zustand";

type View = "loading" | "shell" | "login" | "signup";

interface SessionState {
  view: View;
  username: string;
  busy: boolean;
  registrationOpen: boolean;
  error: string;
  setView: (view: View) => void;
  setUsername: (username: string) => void;
  setBusy: (busy: boolean) => void;
  setRegistrationOpen: (open: boolean) => void;
  setError: (error: string) => void;
  reset: () => void;
}

export const useSession = create<SessionState>()((set) => ({
  view: "loading",
  username: "",
  busy: false,
  registrationOpen: false,
  error: "",
  setView: (view) => set({ view }),
  setUsername: (username) => set({ username }),
  setBusy: (busy) => set({ busy }),
  setRegistrationOpen: (registrationOpen) => set({ registrationOpen }),
  setError: (error) => set({ error }),
  reset: () => set({ view: "login", username: "", busy: false, error: "" }),
}));
