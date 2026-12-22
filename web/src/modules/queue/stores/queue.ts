import { create } from "zustand";
import type { QueueRow } from "../types";

export type Transport = "idle" | "sse" | "poll";

interface QueueState {
  queue: QueueRow[];
  loaded: boolean;
  denyingId: string | null;
  denyReason: string;
  decidingId: string | null;
  transport: Transport;
  setQueue: (queue: QueueRow[]) => void;
  setDenyingId: (id: string | null) => void;
  setDenyReason: (reason: string) => void;
  setDecidingId: (id: string | null) => void;
  setTransport: (transport: Transport) => void;
  reset: () => void;
}

export const useQueue = create<QueueState>()((set) => ({
  queue: [],
  loaded: false,
  denyingId: null,
  denyReason: "",
  decidingId: null,
  transport: "idle",
  setQueue: (queue) => set({ queue, loaded: true }),
  setDenyingId: (denyingId) => set({ denyingId }),
  setDenyReason: (denyReason) => set({ denyReason }),
  setDecidingId: (decidingId) => set({ decidingId }),
  setTransport: (transport) => set({ transport }),
  reset: () =>
    set({
      queue: [],
      loaded: false,
      denyingId: null,
      denyReason: "",
      decidingId: null,
      transport: "idle",
    }),
}));
