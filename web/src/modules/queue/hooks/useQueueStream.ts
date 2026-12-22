import { useEffect } from "react";
import type { ApiResponse } from "../../../lib/api";
import { openQueueStream } from "../../../lib/api-stream";
import { usePreferences } from "../../settings/stores/preferences";
import { useQueue } from "../stores/queue";

export const RECONNECT_DELAY_MS = 5000;

export function useQueueStream(pollQueue: () => Promise<void>): void {
  const setQueue = useQueue((s) => s.setQueue);
  const setTransport = useQueue((s) => s.setTransport);
  const pollInterval = usePreferences((s) => s.pollInterval);

  useEffect(() => {
    pollQueue();
    let closeStream: (() => void) | undefined;
    let pollTimer: number | undefined;
    let reconnectTimer: number | undefined;
    let stopped = false;

    const stopPolling = () => {
      if (pollTimer !== undefined) {
        window.clearInterval(pollTimer);
        pollTimer = undefined;
      }
    };

    const connect = () => {
      closeStream = openQueueStream(
        "/api/console/events",
        (data) => {
          try {
            const body = JSON.parse(data) as ApiResponse["body"];
            setQueue(body?.requests ?? []);
            setTransport("sse");
            stopPolling();
            if (reconnectTimer !== undefined) {
              window.clearTimeout(reconnectTimer);
              reconnectTimer = undefined;
            }
          } catch {
            // unparseable frame — the next tick resyncs
          }
        },
        () => {
          if (stopped) return;
          setTransport("poll");
          if (pollTimer === undefined) pollTimer = window.setInterval(pollQueue, pollInterval * 1000);
          if (reconnectTimer === undefined) {
            reconnectTimer = window.setTimeout(() => {
              reconnectTimer = undefined;
              if (!stopped) connect();
            }, RECONNECT_DELAY_MS);
          }
        },
      );
    };
    connect();
    return () => {
      stopped = true;
      closeStream?.();
      stopPolling();
      if (reconnectTimer !== undefined) window.clearTimeout(reconnectTimer);
      setTransport("idle");
    };
  }, [pollQueue, setQueue, setTransport, pollInterval]);
}
