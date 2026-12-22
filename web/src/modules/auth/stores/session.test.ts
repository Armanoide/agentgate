import { describe, expect, it } from "vitest";
import { useSession } from "./session";

describe("session store", () => {
  it("reset clears session state and returns to login", () => {
    useSession.setState({ view: "shell", username: "alice", busy: true, error: "boom", registrationOpen: true });
    useSession.getState().reset();
    expect(useSession.getState()).toMatchObject({
      view: "login",
      username: "",
      busy: false,
      error: "",
      registrationOpen: true,
    });
  });
});
