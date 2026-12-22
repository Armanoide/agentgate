import { describe, expect, it } from "vitest";
import { useQueue } from "./queue";

describe("queue store", () => {
  it("reset clears queue state", () => {
    useQueue.setState({
      queue: [
        {
          id: "1",
          agent: "a",
          command_raw: "ls",
          target_host: "h",
          level: "LSafe",
          created_at: 1,
          expires_at: 2,
        },
      ],
      loaded: true,
      denyingId: "1",
      denyReason: "no",
      decidingId: "1",
      transport: "sse",
    });
    useQueue.getState().reset();
    expect(useQueue.getState()).toMatchObject({
      queue: [],
      loaded: false,
      denyingId: null,
      denyReason: "",
      decidingId: null,
      transport: "idle",
    });
  });
});
