// Answers that arrive out of order: what is on screen is always about the object that is selected.
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { flushSync, mount, unmount } from "svelte";
import Catalog from "./places/Catalog.svelte";
import Consequences from "./components/Consequences.svelte";
import type { Selection } from "./components/Outline.svelte";
import type { Subject } from "./lib/api";
import { reactive } from "./stale.svelte";

type Pending = { method: string; path: string; body: string; answer: (data: unknown) => Promise<void> };
let pending: Pending[] = [];
let mounted: ReturnType<typeof mount> | undefined;

async function settle() {
  for (let i = 0; i < 10; i++) {
    await new Promise((r) => setTimeout(r, 0));
    flushSync();
  }
}

/** The oldest unanswered request whose method, path and body contain these. */
function request(method: string, path: string, body = ""): Pending {
  const found = pending.find((p) => p.method === method && p.path.endsWith(path) && p.body.includes(body));
  if (!found) throw new Error(`no ${method} ${path} among ${pending.map((p) => `${p.method} ${p.path}`).join(", ")}`);
  pending = pending.filter((p) => p !== found);
  return found;
}

beforeEach(() => {
  pending = [];
  vi.stubGlobal(
    "fetch",
    (path: string, init?: RequestInit) =>
      new Promise<Response>((resolve) =>
        pending.push({
          method: init?.method ?? "GET",
          path,
          body: String(init?.body ?? ""),
          answer: async (data) => {
            resolve(new Response(JSON.stringify(data), { status: 200, headers: { "Content-Type": "application/json" } }));
            await settle();
          },
        }),
      ),
  );
});
afterEach(async () => {
  if (mounted) await unmount(mounted);
  mounted = undefined;
  document.body.innerHTML = "";
  vi.unstubAllGlobals();
});

const pick = (name: string): Selection => ({ kind: "table", namespace: ["s"], name });
const tablePath = (name: string) => `/v1/namespaces/s/tables/${name}`;
const loaded = (name: string) => ({
  "metadata-location": `file:///w/${name}/metadata/0.json`,
  metadata: {
    "format-version": 2,
    "table-uuid": `uuid-${name}`,
    location: `file:///w/${name}`,
    schemas: [{ "schema-id": 0, fields: [{ id: 1, name: `col_${name}`, required: true, type: "long" }] }],
    "current-schema-id": 0,
    "partition-specs": [{ "spec-id": 0, fields: [] }],
    "default-spec-id": 0,
    properties: {},
  },
  labels: { "object-labels": { from: name } },
});
const row = (id: string) => ({ principal: { kind: "user", id, roles: [] }, access: "everything", "matched-policies": [] });
const text = () => document.body.textContent ?? "";
const button = (label: string) =>
  [...document.querySelectorAll("button")].find((b) => b.textContent?.trim() === label) as HTMLButtonElement;

async function catalog(viewAs: Subject | null = null) {
  const props = reactive({ selection: pick("a"), inspector: true, viewAs });
  mounted = mount(Catalog, { target: document.body, props });
  await settle();
  return props;
}

it("a table's metadata, access list and preview never show under another table", async () => {
  const props = await catalog({ id: "bob", kind: "user", roles: [] });
  const table = request("GET", tablePath("a"));
  const access = request("GET", "/tables/a/access");
  const preview = pending.find((p) => p.path.includes("/tables/a/explain"))!;
  props.selection = pick("b");
  await settle();

  await request("GET", tablePath("b")).answer(loaded("b"));
  await request("GET", "/tables/b/access").answer({ rows: [row("reader-of-b")] });
  await table.answer(loaded("a"));
  await access.answer({ rows: [row("reader-of-a")] });
  await preview.answer({ decision: "deny", "matched-policies": ["policy-of-a"], context: "" });

  expect(text()).toContain("col_b");
  expect(text()).not.toContain("col_a");
  expect(text()).toContain("reader-of-b");
  expect(text()).not.toContain("reader-of-a");
  expect(text()).not.toContain("policy-of-a");
});

it("labels saved on one table do not replace the table opened meanwhile", async () => {
  const props = await catalog();
  await request("GET", tablePath("a")).answer(loaded("a"));
  button("Edit labels").click();
  await settle();
  button("Save labels").click();
  await settle();
  const save = request("PUT", "/tables/a/labels");
  props.selection = pick("b");
  await settle();
  await request("GET", tablePath("b")).answer(loaded("b"));
  button("Edit labels").click();
  await settle();
  await save.answer({ "object-labels": { from: "a" } });

  expect(text()).toContain("uuid-b");
  expect(text()).not.toContain("uuid-a");
  // The edit begun on b is still open, still holds b's labels, and saves to b.
  button("Save labels").click();
  await settle();
  expect(request("PUT", "/tables/b/labels").body).toContain('"from":"b"');
});

it("consequences are those of the text on screen", async () => {
  const props = reactive({ source: "first", label: "impact" });
  mounted = mount(Consequences, { target: document.body, props });
  await settle();
  const first = request("POST", "/policies/impact", "first");
  props.source = "second";
  await settle();
  const impact = (id: string) => ({
    checked: { principals: [], tables: 1, evaluations: 1, truncated: false, "unchecked-tables": 0 },
    changes: [{ principal: { kind: "user", id, roles: [] }, resource: "s.t", action: "Read", change: "gains" }],
    note: "",
  });
  await request("POST", "/policies/impact", "second").answer(impact("second-person"));
  await first.answer(impact("first-person"));
  expect(text()).toContain("second-person");
  expect(text()).not.toContain("first-person");
});
