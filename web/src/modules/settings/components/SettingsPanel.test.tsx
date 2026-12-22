import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import SettingsPanel from "./SettingsPanel";
import { usePreferences } from "../stores/preferences";
import { useSession } from "../../auth/stores/session";
import { useQueue } from "../../queue/stores/queue";
import { BaseRequest } from "../../../test/setup";

function stubFetch(
  password: () => Response,
  overrides: { sessions?: () => Response; logoutAll?: () => Response } = {},
) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL) => {
      const url = input instanceof Request ? input.url : String(input);
      if (url.includes("/api/console/password")) return password();
      if (url.includes("/api/console/sessions")) {
        if (overrides.sessions) return overrides.sessions();
        return new Response(
          JSON.stringify({
            sessions: [
              { created_at: 1700000100, current: true },
              { created_at: 1700000000, current: false },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.includes("/api/console/logout-all")) {
        if (overrides.logoutAll) return overrides.logoutAll();
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (url.includes("/api/console/health")) {
        return new Response(
          JSON.stringify({ version: "1.0.0", uptime_sec: 10, queue_depth: 0, dependencies: {} }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ status: "ok" }), { status: 200 });
    }),
  );
}

function openAccount() {
  fireEvent.click(screen.getByRole("button", { name: "Account" }));
}

beforeEach(() => {
  vi.stubGlobal("Request", BaseRequest);
  useSession.setState({ view: "shell", username: "operator" });
  usePreferences.getState().resetPreferences();
});

afterEach(() => {
  vi.unstubAllGlobals();
  useQueue.getState().reset();
  usePreferences.getState().resetPreferences();
  useSession.setState({ view: "loading", username: "", busy: false, error: "" });
});

describe("SettingsPanel sections", () => {
  it("defaults to Appearance, marks it current, and keeps Reset out of the panel header", () => {
    stubFetch(() => new Response(JSON.stringify({ ok: true }), { status: 200 }));
    render(<SettingsPanel />);
    expect(screen.getByLabelText("Theme")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Appearance" })).toHaveAttribute("aria-current", "true");
    expect(screen.getByRole("button", { name: "Queue" })).not.toHaveAttribute("aria-current");
    const reset = screen.getByRole("button", { name: "Reset all preferences" });
    expect(reset).toHaveAttribute("aria-describedby", "pref-reset-hint");
    expect(document.querySelector(".panel-head")?.textContent).not.toContain("Reset");
  });

  it("reaches the Queue section", () => {
    stubFetch(() => new Response(JSON.stringify({ ok: true }), { status: 200 }));
    render(<SettingsPanel />);
    fireEvent.click(screen.getByRole("button", { name: "Queue" }));
    expect(screen.getByRole("button", { name: "Queue" })).toHaveAttribute("aria-current", "true");
    expect(screen.getByLabelText("Fallback poll interval")).toBeInTheDocument();
    expect(screen.getByText("Show raw payload details")).toBeInTheDocument();
  });

  it("toggles preferences with switches", () => {
    stubFetch(() => new Response(JSON.stringify({ ok: true }), { status: 200 }));
    render(<SettingsPanel />);
    const wrap = screen.getByRole("switch", { name: "Show full command (wrap)" });
    fireEvent.click(wrap);
    expect(usePreferences.getState().showFullCommand).toBe(true);

    fireEvent.click(screen.getByRole("button", { name: "Queue" }));
    const banner = screen.getByRole("switch", { name: "Announce new pending requests" });
    fireEvent.click(banner);
    expect(usePreferences.getState().newPendingBanner).toBe(false);
  });

  it("shows Backend inspector and status", () => {
    stubFetch(() => new Response(JSON.stringify({ ok: true }), { status: 200 }));
    render(<SettingsPanel />);
    fireEvent.click(screen.getByRole("button", { name: "Backend" }));
    expect(screen.getByText("/api/console")).toBeInTheDocument();
    expect(screen.getByText("Gateway status")).toBeInTheDocument();
  });
});

describe("SettingsPanel account section", () => {
  it("shows the server error when the current password is refused", async () => {
    stubFetch(
      () => new Response(JSON.stringify({ error: "Invalid current password" }), { status: 400 }),
    );
    render(<SettingsPanel />);
    openAccount();
    fireEvent.change(screen.getByLabelText("Current password"), {
      target: { value: "wrong-password" },
    });
    fireEvent.change(screen.getByLabelText("New password"), {
      target: { value: "newpass123" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));

    expect(await screen.findByText("Invalid current password")).toBeInTheDocument();
  });

  it("confirms a successful password change", async () => {
    stubFetch(() => new Response(JSON.stringify({ status: "ok" }), { status: 200 }));
    render(<SettingsPanel />);
    openAccount();
    fireEvent.change(screen.getByLabelText("Current password"), {
      target: { value: "hunter42-pass" },
    });
    fireEvent.change(screen.getByLabelText("New password"), {
      target: { value: "newpass123" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));

    expect(await screen.findByText(/Password changed/)).toBeInTheDocument();
  });

  it("lists sessions and logs out all sessions, resetting the queue", async () => {
    stubFetch(() => new Response(JSON.stringify({ ok: true }), { status: 200 }));
    useQueue.getState().setQueue([
      {
        id: "r1",
        agent: "a",
        command_raw: "ls",
        target_host: "h",
        level: "LSafe",
        created_at: 1,
        expires_at: 2,
      },
    ]);
    render(<SettingsPanel />);
    openAccount();
    expect(await screen.findByText("current")).toBeInTheDocument();
    expect(screen.getByText("other")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Log out all" }));
    await waitFor(() => expect(useSession.getState().view).toBe("login"));
    expect(useQueue.getState().queue).toEqual([]);
  });

  it("shows error feedback when logout-all fails", async () => {
    stubFetch(() => new Response(JSON.stringify({ ok: true }), { status: 200 }), {
      logoutAll: () =>
        new Response(JSON.stringify({ error: "execution failed" }), { status: 500 }),
    });
    render(<SettingsPanel />);
    openAccount();
    fireEvent.click(screen.getByRole("button", { name: "Log out all" }));
    expect(await screen.findByText("execution failed")).toBeInTheDocument();
    expect(useSession.getState().view).toBe("shell");
  });

  it("returns to login when the sessions fetch answers 401", async () => {
    stubFetch(() => new Response(JSON.stringify({ ok: true }), { status: 200 }), {
      sessions: () => new Response(JSON.stringify({ error: "not authenticated" }), { status: 401 }),
    });
    render(<SettingsPanel />);
    openAccount();
    await waitFor(() => expect(useSession.getState().view).toBe("login"));
  });

  it("returns to login when the password change answers 401", async () => {
    stubFetch(() => new Response(JSON.stringify({ error: "not authenticated" }), { status: 401 }));
    render(<SettingsPanel />);
    openAccount();
    fireEvent.change(screen.getByLabelText("Current password"), {
      target: { value: "hunter42-pass" },
    });
    fireEvent.change(screen.getByLabelText("New password"), {
      target: { value: "newpass123" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    await waitFor(() => expect(useSession.getState().view).toBe("login"));
  });

  it("marks the current password invalid on refusal and clears it on edit", async () => {
    stubFetch(
      () =>
        new Response(
          JSON.stringify({ error: "Invalid current password", code: "invalid_current_password" }),
          { status: 400 },
        ),
    );
    render(<SettingsPanel />);
    openAccount();
    const currentInput = screen.getByLabelText("Current password");
    fireEvent.change(currentInput, { target: { value: "wrong-password" } });
    fireEvent.change(screen.getByLabelText("New password"), {
      target: { value: "newpass123" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    await screen.findByText("Invalid current password");
    expect(currentInput).toHaveAttribute("aria-invalid", "true");

    fireEvent.change(currentInput, { target: { value: "hunter42-pass" } });
    expect(currentInput).not.toHaveAttribute("aria-invalid");
  });
});
