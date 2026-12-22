import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import AuditDashboard from "./AuditDashboard";
import { useSession } from "../../auth/stores/session";
import { BaseRequest } from "../../../test/setup";

function stubFetch() {
  let historyCalls = 0;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL) => {
      const url = input instanceof Request ? input.url : String(input);
      if (url.includes("/api/console/agents")) {
        return new Response(
          JSON.stringify({
            agents: [
              { name: "agent1", public_key: "key", allowed_hosts: ["host1", "host2"], allowed_families: [] },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.includes("/api/console/chain-status")) {
        return new Response(
          JSON.stringify({
            commands: { status: "ok", count: 1 },
            decisions: { status: "ok", count: 0 },
          }),
          { status: 200 },
        );
      }
      if (url.includes("/api/console/history")) {
        if (historyCalls++ > 0) {
          return new Response(JSON.stringify({ total: 0, entries: [] }), { status: 200 });
        }
        return new Response(
          JSON.stringify({
            total: 1,
            entries: [
              {
                kind: "command",
                ts: 1700000000,
                agent: "agent2",
                target_host: "host3",
                level: "LSafe",
                family: "ls",
                command_raw: "ls /tmp",
              },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ status: "ok" }), { status: 200 });
    }),
  );
}

describe("AuditDashboard", () => {
  beforeEach(() => {
    vi.stubGlobal("Request", BaseRequest);
    useSession.setState({ view: "shell", username: "operator" });
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    useSession.setState({ view: "loading", username: "", busy: false, error: "" });
  });

  it("labels the view Logs and offers agent/host selects from inventory and entries", async () => {
    stubFetch();
    render(<AuditDashboard />);
    expect(screen.getByRole("heading", { name: "Logs" })).toBeInTheDocument();
    expect(document.querySelector('search[aria-label="Logs filters"]')).not.toBeNull();

    const agentSelect = screen.getByLabelText("Agent") as HTMLSelectElement;
    const hostSelect = screen.getByLabelText("Host") as HTMLSelectElement;
    expect(await screen.findByRole("option", { name: "agent2" })).toBeInTheDocument();
    expect(await screen.findByRole("option", { name: "host3" })).toBeInTheDocument();
    expect(agentSelect).toHaveValue("");
    expect(Array.from(agentSelect.options).map((o) => o.value)).toEqual(["", "agent1", "agent2"]);
    expect(Array.from(hostSelect.options).map((o) => o.value)).toEqual([
      "",
      "host1",
      "host2",
      "host3",
    ]);
    expect(screen.queryByRole("button", { name: /Export/ })).not.toBeInTheDocument();

    fireEvent.change(agentSelect, { target: { value: "agent2" } });
    expect(agentSelect).toHaveValue("agent2");
    fireEvent.click(screen.getByRole("button", { name: "Apply" }));
    await screen.findByText("No journal entries");
    expect(agentSelect).toHaveValue("agent2");
    expect(Array.from(agentSelect.options).map((o) => o.value)).toContain("agent2");
  });
});
