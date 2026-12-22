import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import AuthForm from "./AuthForm";
import { useSession } from "../stores/session";
import { BaseRequest } from "../../../test/setup";

describe("AuthForm", () => {
  beforeEach(() => {
    vi.stubGlobal("Request", BaseRequest);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    useSession.setState({ view: "login", username: "", busy: false, error: "" });
  });

  it("shows a generic error on 401 and does not leak the response body", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify({ error: "internal detail" }), { status: 401 })),
    );
    render(<AuthForm signup={false} />);
    fireEvent.change(screen.getByLabelText("Operator handle"), { target: { value: "alice" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong-password" } });
    fireEvent.click(screen.getByRole("button", { name: "Connect session" }));

    expect(await screen.findByText("Invalid username or password")).toBeInTheDocument();
    expect(screen.queryByText(/internal detail/)).not.toBeInTheDocument();
    expect(useSession.getState()).toMatchObject({ busy: false, error: "Invalid username or password" });
  });

  it("sets session and shell view on successful login", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify({ username: "alice" }), { status: 200 })),
    );
    render(<AuthForm signup={false} />);
    fireEvent.change(screen.getByLabelText("Operator handle"), { target: { value: "alice" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "correct-password" } });
    fireEvent.click(screen.getByRole("button", { name: "Connect session" }));

    await waitFor(() =>
      expect(useSession.getState()).toMatchObject({ view: "shell", username: "alice", busy: false }),
    );
  });
});
