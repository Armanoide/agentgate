import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { usePreferences } from "../../settings/stores/preferences";
import { useQueue } from "../stores/queue";
import { RECONNECT_DELAY_MS, useQueueStream } from "./useQueueStream";

class FakeEventSource {
  static instances: FakeEventSource[] = [];
  onmessage: ((event: { data: string }) => void) | null = null;
  onerror: (() => void) | null = null;
  closed = false;
  constructor(public url: string) {
    FakeEventSource.instances.push(this);
  }
  close() {
    this.closed = true;
  }
}

describe("useQueueStream", () => {
  beforeEach(() => {
    FakeEventSource.instances = [];
    vi.useFakeTimers();
    vi.stubGlobal("EventSource", FakeEventSource);
    useQueue.getState().reset();
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("falls back to polling on stream error and returns to SSE on a frame", async () => {
    const pollQueue = vi.fn(async () => {});
    const pollMs = usePreferences.getState().pollInterval * 1000;
    const { unmount } = renderHook(() => useQueueStream(pollQueue));

    expect(pollQueue).toHaveBeenCalledTimes(1);
    const first = FakeEventSource.instances[0];
    expect(first.closed).toBe(false);

    act(() => first.onerror?.());
    expect(useQueue.getState().transport).toBe("poll");

    await act(async () => {
      await vi.advanceTimersByTimeAsync(pollMs);
    });
    expect(pollQueue).toHaveBeenCalledTimes(2);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(RECONNECT_DELAY_MS);
    });
    expect(FakeEventSource.instances).toHaveLength(2);

    act(() => FakeEventSource.instances[1].onmessage?.({ data: JSON.stringify({ requests: [] }) }));
    expect(useQueue.getState()).toMatchObject({ transport: "sse", loaded: true });

    await act(async () => {
      await vi.advanceTimersByTimeAsync(pollMs);
    });
    expect(pollQueue).toHaveBeenCalledTimes(2);

    unmount();
    expect(useQueue.getState().transport).toBe("idle");
  });
});
