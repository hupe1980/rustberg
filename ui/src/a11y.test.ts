// The real App, mounted in happy-dom with the API stubbed: axe on every place
// and sheet, and two scripted walks that count the clicks a person needs. Colour contrast needs layout,
// which happy-dom has not got; contrast.test.ts checks it for both schemes from the tokens instead.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { flushSync, mount, unmount } from "svelte";
import axe from "axe-core";
import App from "./App.svelte";
import { forget, remember } from "./lib/session";

const identity = (name: string, roles: string[], purposes: string[] = []) => ({
  principal: { id: `id-${name}`, name, principal_type: "api_key", tenant_id: "acme", roles, purposes, auth_method: "api_key" },
});
const policy = (sequence: number, source: string, note?: string) => ({
  sequence,
  version: `v${sequence}`,
  source,
  author: "id-alice",
  created_at_ms: Date.now() - 60_000,
  note,
  latest_sequence: sequence,
});
const orders = {
  "metadata-location": "file:///w/sales/orders/metadata/00000.metadata.json",
  metadata: {
    "format-version": 2,
    "table-uuid": "01a1ac06-5af7-7f22-915a-47159dcb95d6",
    location: "file:///w/sales/orders",
    schemas: [
      {
        "schema-id": 0,
        fields: [
          { id: 1, name: "order_id", required: true, type: "long" },
          { id: 2, name: "region", required: true, type: "string" },
          { id: 3, name: "email", required: false, type: "string", doc: "Contact address" },
        ],
      },
    ],
    "current-schema-id": 0,
    "partition-specs": [{ "spec-id": 0, fields: [{ "source-id": 2, "field-id": 1000, name: "region", transform: "identity" }] }],
    "default-spec-id": 0,
    properties: { owner: "sales-eng" },
  },
  labels: {
    "object-labels": { owner: "sales-eng" },
    fields: [{ "field-id": 3, labels: { classification: "pii" } }],
  },
  "read-restrictions": {
    "required-row-filter": { type: "eq", term: "region", value: "EU" },
    "required-column-projections": [{ action: "mask", "field-id": 3 }],
  },
};

let who = identity("bob", ["analyst"]);
const seeded = () => policy(1, "permit(principal, action, resource);\n", "Seeded");
let current = seeded();
const puts: unknown[] = [];
const asks: { path: string; body: unknown }[] = [];
const pendingGrant = () => ({
  id: "g-1",
  principal: { kind: "api_key", id: "id-carol" },
  purpose: "model-training",
  days: 14,
  state: "pending",
  reason: "Train the churn model",
  "requested-at": new Date(Date.now() - 3_600_000).toISOString(),
  namespace: ["sales"],
  table: "orders",
});
let review: Record<string, unknown>[] = [];

const asked: string[] = [];
function route(method: string, url: string, body?: string, signedIn = true): [number, unknown] {
  // Every listing here is one page long, and the console asks for the first by its empty token.
  const path = url.replace(/[?&]pageToken=$/, "");
  asked.push(path);
  if (!signedIn) return [401, { error: { message: "Sign in first.", type: "NotAuthorized", code: 401 } }];
  if (path === "/auth/context") return [200, who];
  if (path === "/management/v1/grants") return [200, { review, mine: [] }];
  if (method === "POST" && path.includes("/grants")) {
    asks.push({ path, body: JSON.parse(body ?? "{}") });
    if (path.endsWith("/approve")) review = review.map((g) => ({ ...g, state: "approved", "expires-at": new Date(Date.now() + 7 * 86_400_000).toISOString() }));
    return [path.endsWith("/grants") ? 202 : 200, { id: "g-2", state: "pending" }];
  }
  if (method === "PUT" && path === "/management/v1/namespaces/sales/tables/orders/labels") {
    puts.push(JSON.parse(body ?? "{}"));
    return [200, JSON.parse(body ?? "{}")];
  }
  if (path === "/v1/namespaces") return [200, { namespaces: [["sales"]] }];
  if (path.startsWith("/v1/namespaces?parent=")) return [200, { namespaces: [] }];
  if (path === "/v1/namespaces/sales/tables") return [200, { identifiers: [{ namespace: ["sales"], name: "orders" }] }];
  if (path === "/v1/namespaces/sales/views") return [200, { identifiers: [] }];
  if (path === "/v1/namespaces/sales/tables/orders") return [200, orders];
  if (path === "/management/v1/policies" && method === "GET") return [200, current];
  if (path === "/management/v1/policies" && method === "PUT") {
    const { source, note, expected_sequence } = JSON.parse(body!);
    if (expected_sequence !== current.sequence)
      return [409, { error: { message: "A newer revision is in force.", type: "CommitFailedException", code: 409 } }];
    puts.push(source);
    current = policy(current.sequence + 1, source, note);
    return [200, current];
  }
  if (path.startsWith("/management/v1/policies/history"))
    return [
      200,
      { revisions: [current, ...(current.sequence > 1 ? [seeded()] : [])].map((r) => ({ ...r, source_bytes: 10 })) },
    ];
  if (path.startsWith("/management/v1/policies/revisions/")) return [200, policy(1, "permit(principal, action, resource);\n")];
  if (path === "/management/v1/namespaces/sales/tables/orders/access")
    return [
      200,
      {
        table: "sales.orders",
        rows: [
          { principal: { kind: "group", id: "member of admin", roles: ["admin"] }, access: "everything", grade: { grade: "none", header: "none" }, "matched-policies": ["policy0"] },
          { principal: { kind: "group", id: "member of eu", roles: ["eu"] }, access: "filtered-and-masked", grade: { grade: "cooperative", header: "cooperative;masked" }, "matched-policies": ["policy1"] },
          { principal: { kind: "anyone", id: "anyone", roles: [] }, access: "nothing", "matched-policies": [] },
        ],
        note: "For the principals the rules in force name; not a proof for anyone else.",
      },
    ];
  if (path === "/management/v1/policies/impact" && method === "POST")
    return [
      200,
      {
        checked: { principals: [{ kind: "group", id: "member of marketing", roles: ["marketing"] }], tables: 1, evaluations: 5, truncated: false, "unchecked-tables": 0 },
        changes: [
          {
            principal: { kind: "group", id: "member of marketing", roles: ["marketing"] },
            resource: "sales.orders",
            action: "Read",
            change: "gains",
            after: { grade: "architectural", header: "architectural" },
          },
        ],
        note: "Exact for the principals and tables listed; not a proof for anyone else.",
      },
    ];
  if (path.startsWith("/management/v1/namespaces/sales/tables/orders/explain"))
    return [
      200,
      {
        principal: { id: "carol", kind: "user", tenant: "acme", roles: ["eu"] },
        decision: "allow",
        "matched-policies": ["policy1"],
        "read-restrictions": orders["read-restrictions"],
        enforcement: {
          grade: "cooperative",
          columns: [],
          masked: true,
          header: "cooperative;masked",
          remedy: "A column mask is always cooperative: every delivered file holds the raw column.",
        },
        context: "Evaluated at the current UTC hour with no source address.",
      },
    ];
  return [404, { error: { message: `no fixture for ${method} ${path}`, type: "NotFound", code: 404 } }];
}

let app: ReturnType<typeof mount> | undefined;
let actions = 0;

async function settle() {
  for (let i = 0; i < 20; i++) {
    await new Promise((r) => setTimeout(r, 0));
    flushSync();
  }
}
async function open(hash: string) {
  location.hash = hash;
  window.dispatchEvent(new HashChangeEvent("hashchange"));
  await settle();
}
function button(name: string | RegExp): HTMLButtonElement {
  const found = [...document.querySelectorAll("button")].find((b) =>
    typeof name === "string" ? b.textContent?.trim() === name : name.test(b.textContent ?? ""),
  );
  if (!found) throw new Error(`no button ${name}`);
  return found;
}
async function click(name: string | RegExp) {
  actions++;
  button(name).click();
  await settle();
}
async function violations() {
  const result = await axe.run(document.body, { rules: { "color-contrast": { enabled: false } } });
  return result.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`);
}

beforeEach(async () => {
  vi.stubGlobal("fetch", async (path: string, init?: RequestInit) => {
    const auth = (init?.headers as Record<string, string> | undefined)?.Authorization;
    const [status, data] = route(init?.method ?? "GET", path, init?.body as string | undefined, !!auth);
    const headers: Record<string, string> = { "Content-Type": "application/json", "x-request-id": "0190-ref" };
    if (path === "/v1/namespaces/sales/tables/orders") headers["rustberg-enforcement"] = "architectural";
    return new Response(JSON.stringify(data), { status, headers });
  });
  vi.stubGlobal("matchMedia", (q: string) => ({ matches: false, media: q, addEventListener() {}, removeEventListener() {} }));
  location.hash = "";
  current = seeded();
  actions = 0;
  puts.length = 0;
  asks.length = 0;
  asked.length = 0;
  review = [];
});
afterEach(() => {
  if (app) unmount(app);
  app = undefined;
  forget();
  document.body.innerHTML = "";
  vi.unstubAllGlobals();
});

async function start(as: ReturnType<typeof identity> | null) {
  if (as) {
    who = as;
    remember("rb_test_key");
  }
  app = mount(App, { target: document.body.appendChild(document.createElement("div")) });
  await settle();
}

describe("accessibility (axe, every place and sheet)", () => {
  it("sign-in", async () => {
    await start(null);
    expect(document.body.textContent).toContain("Sign in");
    expect(await violations()).toEqual([]);
  });

  it("catalog with a restricted table, policies, versions, you, connect, ⌘K", async () => {
    current = policy(2, "permit(principal, action, resource);\n// two\n", "Second");
    await start(identity("bob", ["analyst"]));
    await open("#/catalog/table/sales/orders");
    expect(document.body.textContent).toContain("Restricted");
    expect(await violations()).toEqual([]);

    await open("#/policies");
    expect(await violations()).toEqual([]);
    await open("#/policies/versions");
    expect(document.querySelector('dialog')?.textContent).toContain("Restoring revision 1");
    expect(await violations()).toEqual([]);
    await click("Done");

    await open("#/you");
    expect(await violations()).toEqual([]);
    await click(/Connect a client/);
    expect(await violations()).toEqual([]);
    await click("Done");

    await click(/Go to/);
    expect(document.querySelector('[role="combobox"]')).not.toBeNull();
    expect(await violations()).toEqual([]);
  }, 20_000);
});

describe("labels", () => {
  it("shows each field's labels, edits them in place, and sends the spec's shape", async () => {
    await start(identity("alice", ["admin"]));
    await open("#/catalog/table/sales/orders");
    expect(document.body.textContent).toContain("classification=pii");

    await click(/Edit labels/);
    const region = document.querySelector<HTMLInputElement>('input[aria-label="Labels on region"]')!;
    region.value = "classification=internal";
    region.dispatchEvent(new Event("input", { bubbles: true }));
    expect(await violations()).toEqual([]);
    await click(/Save labels/);

    expect(puts.at(-1)).toEqual({
      "object-labels": { owner: "sales-eng" },
      fields: [
        { "field-id": 2, labels: { classification: "internal" } },
        { "field-id": 3, labels: { classification: "pii" } },
      ],
    });
    expect(document.body.textContent).toContain("classification=internal");
  });
});

describe("enforcement, seen", () => {
  it("states the grade from the header in words", async () => {
    await start(identity("bob", ["analyst"]));
    await open("#/catalog/table/sales/orders");
    expect(document.body.textContent).toContain("Holds against any engine");
  });

  it("View as previews another principal through the what-if, says so, and ends", async () => {
    await start(identity("alice", ["admin"]));
    await open("#/catalog/table/sales/orders");
    const who = document.querySelector('[aria-label="Who can read this table, and in what form"]')?.textContent ?? "";
    expect(who).toMatch(/filtered, masked\s*· cooperative/);
    expect(who).toContain("nothing");
    const eye = document.querySelector<HTMLButtonElement>('button[aria-label^="View as"]')!;
    eye.click();
    await settle();
    expect(await violations()).toEqual([]);
    const field = document.querySelector<HTMLInputElement>('dialog input')!;
    field.value = "carol";
    field.dispatchEvent(new Event("input", { bubbles: true }));
    flushSync();
    // A preview sends only the what-if, with the signed-in credential.
    const seen: { path: string; auth: string | undefined }[] = [];
    const real = globalThis.fetch;
    vi.stubGlobal("fetch", async (path: string, init?: RequestInit) => {
      seen.push({ path, auth: (init?.headers as Record<string, string> | undefined)?.Authorization });
      return real(path, init);
    });
    await click("Preview");
    expect(seen.length).toBeGreaterThan(0);
    expect(seen.every((r) => r.path.includes("/explain?principal=carol"))).toBe(true);
    expect(seen.every((r) => r.auth === "Bearer rb_test_key")).toBe(true);

    expect(document.body.textContent).toContain("Previewing as carol");
    expect(document.body.textContent).toContain("would see");
    expect(document.body.textContent).toContain("Holds only in an engine that applies it");
    expect(document.body.textContent).toContain("nothing was read as carol");
    expect(await violations()).toEqual([]);

    document.querySelector<HTMLButtonElement>('button[aria-label^="End preview"]')!.click();
    await settle();
    expect(document.body.textContent).toContain("What you can see");
  });
});

describe("actions a person needs", () => {
  it("⌘K finds a table the sidebar never opened, a name before an action that merely contains it", async () => {
    await start(identity("bob", ["analyst"]));
    await click(/Go to/);
    const field = document.querySelector<HTMLInputElement>('[role="combobox"]')!;
    field.value = "or";
    field.dispatchEvent(new Event("input", { bubbles: true }));
    await settle();
    const options = [...document.querySelectorAll('[role="option"]')].map((o) => o.textContent?.trim());
    expect(options[0]).toMatch(/^orders/);
  });

  it("from /ui to a table's schema in three or fewer", async () => {
    await start(identity("bob", ["analyst"]));
    await click("sales");
    await click("orders");
    expect([...document.querySelectorAll("h2")].some((h) => h.textContent === "Schema")).toBe(true);
    expect(document.body.textContent).toContain("order_id");
    expect(actions).toBeLessThanOrEqual(3);
  });

  it("from an edit to an installed revision in three or fewer, the diff seen first", async () => {
    await start(identity("alice", ["admin"]));
    await open("#/policies");
    await click("Edit");
    actions = 0; // the edit itself is where the walk starts
    const text = document.querySelector("textarea")!;
    text.value += "// reviewed\n";
    text.dispatchEvent(new Event("input", { bubbles: true }));
    flushSync();

    await click("Review…");
    const consequences = document.querySelector('[aria-label="What saving would change, for whom"]')?.textContent ?? "";
    expect(consequences).toContain("Members of marketing");
    expect(consequences).toContain("gains");
    expect(consequences).toContain("Read on sales.orders");
    expect(consequences).toContain("not a proof");
    expect(await violations()).toEqual([]);
    expect(document.querySelector('[aria-label="Changes to the policy set"]')?.textContent).toContain("// reviewed");
    expect(puts).toHaveLength(0);
    await click("Save");
    expect(puts).toHaveLength(1);
    expect(document.body.textContent).toContain("Installed as revision 2");
    expect(actions).toBeLessThanOrEqual(3);
  });

  it("a rule set somebody else changed meanwhile is shown before it is replaced", async () => {
    await start(identity("alice", ["admin"]));
    await open("#/policies");
    await click("Edit");
    const text = document.querySelector("textarea")!;
    text.value += "// mine\n";
    text.dispatchEvent(new Event("input", { bubbles: true }));
    flushSync();
    current = policy(current.sequence + 1, "// theirs\n", "meanwhile");

    await click("Review…");
    await click("Save");
    expect(puts).toHaveLength(0);
    expect(document.body.textContent).toContain(`Revision ${current.sequence} was installed while you were editing`);
    const diff = document.querySelector('[aria-label="Changes to the policy set"]')?.textContent ?? "";
    expect(diff).toContain("// theirs");
    expect(diff).toContain("// mine");

    await click("Save");
    expect(puts).toHaveLength(1);
  });
});

describe("access", () => {
  it("an owner shortens and approves a request; a requester asks by name", async () => {
    review = [pendingGrant()];
    await start(identity("bob", ["steward"], ["model-training"]));
    await open("#/access");
    expect(document.body.textContent).toContain("To review");
    expect(document.body.textContent).toContain("Train the churn model");
    expect(await violations()).toEqual([]);

    const term = document.querySelector<HTMLInputElement>(".term input")!;
    term.value = "7";
    term.dispatchEvent(new Event("input", { bubbles: true }));
    await click(/Approve/);
    expect(asks.at(-1)).toEqual({ path: "/management/v1/namespaces/sales/tables/orders/grants/g-1/approve", body: { days: 7 } });
    expect(document.body.textContent).toContain("Active grants on your tables");
    expect(await violations()).toEqual([]);

    await open("#/access/request/sales/orders");
    expect(document.querySelector<HTMLInputElement>('input[placeholder="namespace.table"]')!.value).toBe("sales.orders");
    document.querySelector<HTMLFormElement>("form.ask")!.requestSubmit();
    await settle();
    expect(asks.at(-1)).toEqual({
      path: "/management/v1/namespaces/sales/tables/orders/grants",
      body: { purpose: "model-training", days: 30 },
    });
    expect(document.querySelector('[role="status"]')?.textContent).toContain("If sales.orders exists");
    expect(await violations()).toEqual([]);
  });

  it("a table you may not see offers to ask its owners, and its namespace is listed once per opening", async () => {
    await start(identity("bob", ["analyst"], ["model-training"]));
    await open("#/catalog/table/crm/people");
    // The sidebar opens the selection's namespace; one that fails to load is not retried in a loop.
    const count = (path: string) => asked.filter((p) => p === path).length;
    expect(count("/v1/namespaces/crm/tables")).toBe(count("/v1/namespaces/crm/tables/people"));
    const ask = [...document.querySelectorAll("a")].find((a) => a.textContent?.includes("Ask for access"));
    expect(ask?.getAttribute("href")).toBe("#/access/request/crm/people");
    expect(await violations()).toEqual([]);
  });

  it("does not offer approval of your own request", async () => {
    review = [{ ...pendingGrant(), principal: { kind: "api_key", id: "id-carol" } }];
    await start(identity("carol", ["steward"], ["model-training"]));
    await open("#/access");
    expect(document.body.textContent).toContain("another owner decides");
    expect(() => button(/Approve/)).toThrow();
  });
});

describe("nothing outlives what it was about", () => {
  const write = (line: string) => {
    const text = document.querySelector("textarea")!;
    text.value += line;
    text.dispatchEvent(new Event("input", { bubbles: true }));
    flushSync();
  };
  const signIn = async (as: ReturnType<typeof identity>) => {
    who = as;
    const field = document.querySelector<HTMLInputElement>("#credential")!;
    field.value = "rb_another_key";
    field.dispatchEvent(new Event("input", { bubbles: true }));
    flushSync();
    document.querySelector("form")!.requestSubmit();
    await settle();
  };
  /** The server stops accepting the credential: the next request ends the session. */
  const expire = async () => {
    const real = globalThis.fetch;
    vi.stubGlobal("fetch", async () => new Response("{}", { status: 401 }));
    await open("#/access");
    vi.stubGlobal("fetch", real);
    expect(document.querySelector("#credential")).not.toBeNull();
  };

  it("a draft survives leaving the page and signing in again, and only for who wrote it", async () => {
    await start(identity("alice", ["admin"]));
    await open("#/policies");
    await click("Edit");
    write("// unfinished\n");
    await open("#/catalog");
    await open("#/policies");
    expect(document.querySelector("textarea")?.value).toContain("// unfinished");

    await expire();
    await signIn(identity("alice", ["admin"]));
    await open("#/policies");
    expect(document.querySelector("textarea")?.value).toContain("// unfinished");

    await expire();
    await signIn(identity("bob", ["admin"]));
    await open("#/policies");
    expect(document.querySelector("textarea")).toBeNull();
  });

  it("a draft is saved against the revision it was written on", async () => {
    await start(identity("alice", ["admin"]));
    await open("#/policies");
    await click("Edit");
    write("// mine\n");
    await open("#/catalog");
    current = policy(current.sequence + 1, "// theirs\n", "meanwhile");
    await open("#/policies");
    await click("Review…");
    await click("Save");
    expect(puts).toHaveLength(0);
    expect(document.body.textContent).toContain("was installed while you were editing");
  });

  it("an ended session takes its preview and its badge with it", async () => {
    review = [pendingGrant()];
    await start(identity("alice", ["admin"]));
    expect(document.querySelector(".badge")).not.toBeNull();
    document.querySelector<HTMLButtonElement>('button[aria-label^="View as"]')!.click();
    await settle();
    const field = document.querySelector<HTMLInputElement>("dialog input")!;
    field.value = "carol";
    field.dispatchEvent(new Event("input", { bubbles: true }));
    flushSync();
    await click("Preview");
    expect(document.body.textContent).toContain("Previewing as carol");

    await expire();
    review = [];
    await signIn(identity("bob", ["analyst"]));
    expect(document.body.textContent).toContain("Viewing as bob");
    expect(document.querySelector(".badge")).toBeNull();
  });

  it("a namespace that failed to load is asked again, and shows what it holds", async () => {
    await start(identity("bob", ["analyst"]));
    const real = globalThis.fetch;
    vi.stubGlobal("fetch", async () => new Response(JSON.stringify({ error: { message: "Try again later." } }), { status: 503 }));
    await click("sales");
    expect(document.body.textContent).toContain("Try again later.");
    vi.stubGlobal("fetch", real);
    await click("sales");
    await click("sales");
    expect(document.body.textContent).not.toContain("Try again later.");
    expect(document.body.textContent).toContain("orders");
  });
});

it("a term left blank approves nothing", async () => {
  review = [pendingGrant()];
  await start(identity("bob", ["steward"], ["model-training"]));
  await open("#/access");
  const term = document.querySelector<HTMLInputElement>(".term input")!;
  for (const wrong of ["", "0", "15", "1.5"]) {
    term.value = wrong;
    term.dispatchEvent(new Event("input", { bubbles: true }));
    flushSync();
    expect(button(/Approve/).disabled, `term ${wrong}`).toBe(true);
  }
});

it("a sheet is a modal dialog: Escape closes it and focus goes back", async () => {
  await start(identity("bob", ["analyst"]));
  const eye = document.querySelector<HTMLButtonElement>('button[aria-label^="View as"]')!;
  eye.focus();
  eye.click();
  await settle();
  const dialog = document.querySelector("dialog")!;
  expect(dialog.open).toBe(true);
  dialog.dispatchEvent(new Event("cancel", { cancelable: true }));
  await settle();
  expect(document.querySelector("dialog")).toBeNull();
  expect(document.activeElement).toBe(eye);
});
