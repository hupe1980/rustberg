import { describe, expect, it } from "vitest";
import { fieldLabels, formatPairs, parsePairs, toLabels } from "./labels";

describe("labels", () => {
  it("reads what people type, forgivingly", () => {
    expect(parsePairs(" classification = pii ,, owner=crm ,training")).toEqual({
      classification: "pii",
      owner: "crm",
      training: "",
    });
  });

  it("writes them back the same way every time", () => {
    expect(formatPairs({ owner: "crm", classification: "pii", training: "" })).toBe("classification=pii, owner=crm, training");
  });

  it("round-trips the edit form into the spec's shape, without empty entries", () => {
    const labels = toLabels("training=allowed", new Map([[3, "classification=pii"], [1, " "]]));
    expect(labels).toEqual({
      "object-labels": { training: "allowed" },
      fields: [{ "field-id": 3, labels: { classification: "pii" } }],
    });
    expect(fieldLabels(labels, 3)).toEqual({ classification: "pii" });
    expect(fieldLabels(labels, 1)).toEqual({});
  });
});
