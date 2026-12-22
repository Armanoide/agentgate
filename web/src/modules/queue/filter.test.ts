import { describe, expect, it } from "vitest";
import { filterRows, sortBy, sortRows } from "./filter";
import type { QueueRow } from "./types";

const row = (overrides: Partial<QueueRow>): QueueRow => ({
  id: "id",
  agent: "agent",
  command_raw: "ls",
  target_host: "host",
  level: "LSafe",
  created_at: 1,
  expires_at: 100,
  ...overrides,
});

describe("filterRows", () => {
  const rows = [
    row({ id: "1", agent: "alpha", command_raw: "docker ps", target_host: "web1" }),
    row({ id: "2", agent: "beta", command_raw: "df -h", target_host: "db1" }),
    row({ id: "3", agent: "gamma", command_raw: "systemctl restart nginx", target_host: "web2", level: "LDanger" }),
  ];

  it("matches search across agent, command_raw and target_host, case-insensitively", () => {
    expect(filterRows(rows, "ALPHA", "all").map((r) => r.id)).toEqual(["1"]);
    expect(filterRows(rows, "DOCKER", "all").map((r) => r.id)).toEqual(["1"]);
    expect(filterRows(rows, "WEB", "all").map((r) => r.id)).toEqual(["1", "3"]);
    expect(filterRows(rows, "  db1 ", "all").map((r) => r.id)).toEqual(["2"]);
  });

  it("returns all rows for empty search", () => {
    expect(filterRows(rows, "", "all")).toHaveLength(3);
  });

  it("filters by level", () => {
    expect(filterRows(rows, "", "LDanger").map((r) => r.id)).toEqual(["3"]);
    expect(filterRows(rows, "", "LSafe").map((r) => r.id)).toEqual(["1", "2"]);
    expect(filterRows(rows, "web", "LSafe").map((r) => r.id)).toEqual(["1"]);
  });

  it("returns an empty list when nothing matches", () => {
    expect(filterRows(rows, "nope", "all")).toEqual([]);
    expect(filterRows(rows, "", "LReview")).toEqual([]);
  });
});

describe("sortBy", () => {
  it("sorts agent and command text asc/desc with natural collation", () => {
    const rows = [
      row({ id: "1", agent: "agent10", command_raw: "b" }),
      row({ id: "2", agent: "agent2", command_raw: "a" }),
      row({ id: "3", agent: "agent1", command_raw: "c" }),
    ];
    expect(sortBy(rows, { key: "agent", dir: "asc" }).map((r) => r.id)).toEqual(["3", "2", "1"]);
    expect(sortBy(rows, { key: "agent", dir: "desc" }).map((r) => r.id)).toEqual(["1", "2", "3"]);
    expect(sortBy(rows, { key: "command", dir: "asc" }).map((r) => r.id)).toEqual(["2", "1", "3"]);
    expect(sortBy(rows, { key: "command", dir: "desc" }).map((r) => r.id)).toEqual(["3", "1", "2"]);
  });

  it("sorts risk by rank asc/desc", () => {
    const rows = [
      row({ id: "safe", level: "LSafe" }),
      row({ id: "review", level: "LReview" }),
      row({ id: "danger", level: "LDanger" }),
    ];
    expect(sortBy(rows, { key: "risk", dir: "asc" }).map((r) => r.id)).toEqual(["danger", "review", "safe"]);
    expect(sortBy(rows, { key: "risk", dir: "desc" }).map((r) => r.id)).toEqual(["safe", "review", "danger"]);
  });

  it("sorts age asc/desc and keeps legacy rows without created_at last", () => {
    const rows = [
      row({ id: "legacy", created_at: null }),
      row({ id: "old", created_at: 10 }),
      row({ id: "new", created_at: 20 }),
    ];
    expect(sortBy(rows, { key: "age", dir: "asc" }).map((r) => r.id)).toEqual(["old", "new", "legacy"]);
    expect(sortBy(rows, { key: "age", dir: "desc" }).map((r) => r.id)).toEqual(["new", "old", "legacy"]);
  });
});

describe("sortRows default preference", () => {
  it("sorts by danger rank then age", () => {
    const rows = [
      row({ id: "safe", level: "LSafe", created_at: 1 }),
      row({ id: "review-new", level: "LReview", created_at: 20 }),
      row({ id: "danger", level: "LDanger", created_at: 30 }),
      row({ id: "review-old", level: "LReview", created_at: 10 }),
    ];
    expect(sortRows(rows, "danger").map((r) => r.id)).toEqual(["danger", "review-old", "review-new", "safe"]);
  });

  it("sorts by age and keeps legacy last", () => {
    const rows = [
      row({ id: "legacy", created_at: null }),
      row({ id: "new", created_at: 20 }),
      row({ id: "old", created_at: 10 }),
    ];
    expect(sortRows(rows, "age").map((r) => r.id)).toEqual(["old", "new", "legacy"]);
  });

  it("sorts by expiry", () => {
    const rows = [
      row({ id: "late", expires_at: 300 }),
      row({ id: "early", expires_at: 100 }),
      row({ id: "mid", expires_at: 200 }),
    ];
    expect(sortRows(rows, "expiry").map((r) => r.id)).toEqual(["early", "mid", "late"]);
  });
});
