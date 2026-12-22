import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { usePreferences } from "../../settings/stores/preferences";
import { useQueue } from "../stores/queue";
import type { QueueRow } from "../types";
import QueueDashboard from "./QueueDashboard";

const row = (id: string): QueueRow => ({
  id,
  agent: "a",
  command_raw: "ls",
  target_host: "h",
  level: "LSafe",
  created_at: 1,
  expires_at: Date.now() + 60000,
});

describe("QueueDashboard new-pending banner", () => {
  afterEach(() => {
    useQueue.getState().reset();
    usePreferences.getState().resetPreferences();
  });

  it("accumulates new rows and decrements when rows leave", () => {
    render(<QueueDashboard error="" onDecide={vi.fn()} />);

    act(() => useQueue.getState().setQueue([row("1")]));
    expect(screen.queryByText(/new pending/)).not.toBeInTheDocument();

    act(() => useQueue.getState().setQueue([row("1"), row("2"), row("3")]));
    expect(screen.getByText(/2 new pending/)).toBeInTheDocument();

    act(() => useQueue.getState().setQueue([row("1"), row("2")]));
    expect(screen.getByText(/1 new pending/)).toBeInTheDocument();
  });
});

describe("QueueDashboard search and sort", () => {
  afterEach(() => {
    useQueue.getState().reset();
    usePreferences.getState().resetPreferences();
  });

  it("filters rows by search and reports no matches separately from an empty queue", () => {
    render(<QueueDashboard error="" onDecide={vi.fn()} />);
    act(() =>
      useQueue.getState().setQueue([
        row("1"),
        { ...row("2"), agent: "beta", command_raw: "docker ps", target_host: "db1" },
      ]),
    );
    expect(screen.getByText("ls")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Search"), { target: { value: "DOCKER" } });
    expect(screen.getByText("docker ps")).toBeInTheDocument();
    expect(screen.queryByText("ls")).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Search"), { target: { value: "zzz" } });
    expect(screen.getByText("No matching requests")).toBeInTheDocument();
  });

  it("filters rows by level", () => {
    render(<QueueDashboard error="" onDecide={vi.fn()} />);
    act(() =>
      useQueue.getState().setQueue([
        row("1"),
        { ...row("2"), level: "LDanger", command_raw: "rm /tmp/x" },
      ]),
    );

    fireEvent.change(screen.getByLabelText("Level"), { target: { value: "LDanger" } });
    expect(screen.getByText("rm /tmp/x")).toBeInTheDocument();
    expect(screen.queryByText("ls")).not.toBeInTheDocument();
  });

  it("shows the empty-queue message only when the queue has no rows", () => {
    render(<QueueDashboard error="" onDecide={vi.fn()} />);
    expect(screen.getByText("Queue empty")).toBeInTheDocument();
    act(() => useQueue.getState().setQueue([row("1")]));
    expect(screen.queryByText("Queue empty")).not.toBeInTheDocument();
  });

  it("toggles aria-sort on sortable headers", () => {
    render(<QueueDashboard error="" onDecide={vi.fn()} />);
    const agentButton = screen.getByRole("button", { name: "Sort by Agent" });
    const agentHeader = agentButton.closest("th")!;
    const riskHeader = screen.getByRole("button", { name: "Sort by Risk" }).closest("th")!;

    expect(riskHeader).toHaveAttribute("aria-sort", "ascending");
    expect(agentHeader).not.toHaveAttribute("aria-sort");

    fireEvent.click(agentButton);
    expect(agentHeader).toHaveAttribute("aria-sort", "ascending");
    expect(riskHeader).not.toHaveAttribute("aria-sort");

    fireEvent.click(agentButton);
    expect(agentHeader).toHaveAttribute("aria-sort", "descending");
  });
});
