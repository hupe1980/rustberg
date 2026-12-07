import { describe, expect, it } from "vitest";
import type { TableGrant } from "./api";
import { isOwn, parseTable, remaining, who } from "./grants";

const grant = (over: Partial<TableGrant> = {}): TableGrant => ({
  id: "g1",
  principal: { kind: "user", id: "alice" },
  purpose: "training",
  days: 7,
  state: "pending",
  "requested-at": "2026-12-01T00:00:00Z",
  namespace: ["crm"],
  table: "people",
  ...over,
});

describe("grants", () => {
  it("reads a dotted table name, the last segment being the table", () => {
    expect(parseTable(" sales.eu.orders ")).toEqual({ namespace: ["sales", "eu"], name: "orders" });
    expect(parseTable("orders")).toBeNull();
    expect(parseTable("sales..orders")).toBeNull();
  });

  it("says how long is left", () => {
    const now = Date.parse("2026-12-01T00:00:00Z");
    expect(remaining(undefined, now)).toBe("not yet approved");
    expect(remaining("2026-11-30T00:00:00Z", now)).toBe("expired");
    expect(remaining("2026-12-01T00:30:00Z", now)).toBe("less than an hour left");
    expect(remaining("2026-12-01T05:00:00Z", now)).toBe("5 h left");
    expect(remaining("2026-12-08T00:00:00Z", now)).toBe("7 days left");
  });

  it("names the requester and knows your own request", () => {
    expect(who(grant())).toBe("User alice");
    expect(who(grant({ principal: { kind: "api_key", id: "etl" } }))).toBe("API key etl");
    expect(isOwn(grant(), { id: "alice", principal_type: "user" })).toBe(true);
    expect(isOwn(grant(), { id: "alice", principal_type: "api_key" })).toBe(false);
    expect(isOwn(grant(), undefined)).toBe(false);
  });
});
