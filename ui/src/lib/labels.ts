// Labels as people type them — `classification=pii, owner=crm` — and as the server stores them.
import type { Labels } from "./api";

export type Pairs = Record<string, string>;

/** `k=v, k2=v2` → pairs. A bare `k` is `k=""`; blanks are dropped; a later key wins. */
export function parsePairs(text: string): Pairs {
  const out: Pairs = {};
  for (const entry of text.split(",")) {
    const [key, ...rest] = entry.split("=");
    const k = key!.trim();
    if (k) out[k] = rest.join("=").trim();
  }
  return out;
}

/** pairs → `k=v, k2=v2`, sorted, so an unchanged set reads the same every time. */
export const formatPairs = (pairs: Pairs | undefined): string =>
  Object.entries(pairs ?? {})
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => (v ? `${k}=${v}` : k))
    .join(", ");

/** The labels on one field, or none. */
export const fieldLabels = (labels: Labels | undefined, id: number): Pairs =>
  labels?.fields?.find((f) => f["field-id"] === id)?.labels ?? {};

/** The edit form's text back into the spec's `Labels`, dropping empty entries. */
export function toLabels(object: string, fields: Map<number, string>): Labels {
  const out: Labels = {};
  const objectLabels = parsePairs(object);
  if (Object.keys(objectLabels).length) out["object-labels"] = objectLabels;
  const list = [...fields]
    .map(([id, text]) => ({ "field-id": id, labels: parsePairs(text) }))
    .filter((f) => Object.keys(f.labels).length)
    .sort((a, b) => a["field-id"] - b["field-id"]);
  if (list.length) out.fields = list;
  return out;
}
