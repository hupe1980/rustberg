<script lang="ts">
  // Access you ask for, access you hold, and — for a table's owners — the requests waiting on you.
  // Asking never reveals whether a table exists: the answer is the same, and you hear back only when an
  // owner says yes. Everything here is the server's answer; nothing is decided in the browser.
  import Symbol from "../components/Symbol.svelte";
  import { ApiError, askAccess, decideGrant, inbox, type Identity, type Inbox, type TableGrant } from "../lib/api";
  import { ago, ident } from "../lib/format";
  import { isOwn, parseTable, remaining, who } from "../lib/grants";

  let {
    identity,
    dev,
    askFor = "",
    onreview,
    onopen,
  }: {
    identity: Identity | null;
    dev: boolean;
    askFor?: string;
    onreview: (pending: number) => void;
    onopen: (s: { kind: "table"; namespace: string[]; name: string }) => void;
  } = $props();

  const me = $derived(identity?.principal);
  const purposes = $derived(me?.purposes ?? []);

  let data = $state<Inbox | null>(null);
  let loadError = $state<ApiError | null>(null);
  let busy = $state<string | null>(null);
  let rowError = $state<{ id: string; message: string } | null>(null);
  // An approver may shorten the term; keyed by grant id.
  let terms = $state<Record<string, number>>({});

  async function refresh() {
    try {
      data = await inbox();
      loadError = null;
      onreview(data.review.filter((g) => g.state === "pending").length);
    } catch (e) {
      loadError = e as ApiError;
    }
  }
  $effect(() => {
    if (!dev) void refresh();
  });

  const term = (g: TableGrant) => terms[g.id] ?? g.days;
  const termHolds = (g: TableGrant) => Number.isInteger(term(g)) && term(g) >= 1 && term(g) <= g.days;

  const pending = $derived(data?.review.filter((g) => g.state === "pending") ?? []);
  const active = $derived(data?.review.filter((g) => g.state === "approved") ?? []);

  async function decide(g: TableGrant, verb: "approve" | "deny" | "revoke") {
    busy = g.id;
    rowError = null;
    try {
      await decideGrant(g, verb, verb === "approve" ? { days: term(g) } : {});
      await refresh();
    } catch (e) {
      rowError = { id: g.id, message: (e as ApiError).message };
    } finally {
      busy = null;
    }
  }

  // ── Asking ───────────────────────────────────────────────────────────────
  let table = $state("");
  let purpose = $state("");
  let days = $state(30);
  let reason = $state("");
  let asked = $state<string | null>(null);
  let askError = $state("");
  $effect(() => {
    if (askFor) table = askFor;
  });
  $effect(() => {
    if (!purpose && purposes.length) purpose = purposes[0]!;
  });
  const target = $derived(parseTable(table));

  async function ask(e: SubmitEvent) {
    e.preventDefault();
    if (!target || !purpose) return;
    askError = "";
    asked = null;
    try {
      await askAccess(target.namespace, target.name, { purpose, days, reason: reason.trim() || undefined });
      asked = ident(target.namespace, target.name);
      reason = "";
    } catch (err) {
      askError = (err as ApiError).message;
    }
  }
</script>

<section class="page" aria-labelledby="access-title">
  <header>
    <h1 id="access-title">Access</h1>
    <p class="muted">Ask a table's owners for read access, for one purpose and a few days. Owners approve here; access lapses on its own.</p>
  </header>

  {#if dev}
    <div class="card"><p class="muted">Authentication is disabled on this server, so there is nobody to grant access to.</p></div>
  {:else}
    {#if loadError}<p class="state denied" role="alert"><Symbol name="warning" size={13} />{loadError.message}</p>{/if}

    {#if pending.length || active.length}
      <div class="card">
        <h2 class="section-title">To review</h2>
        {#if !pending.length}<p class="muted small">No requests are waiting on you.</p>{/if}
        <ul class="rows">
          {#each pending as g (g.id)}
            <li class="row">
              <div class="what">
                <p><strong>{who(g)}</strong> asks to read <button class="link mono" onclick={() => onopen({ kind: "table", namespace: g.namespace, name: g.table })}>{ident(g.namespace, g.table)}</button></p>
                <p class="muted small">
                  for <span class="chip">{g.purpose}</span> · {g.days} {g.days === 1 ? "day" : "days"} · asked {ago(Date.parse(g["requested-at"]))}
                </p>
                {#if g.reason}<blockquote>{g.reason}</blockquote>{/if}
                {#if rowError?.id === g.id}<p class="state denied small" role="alert">{rowError.message}</p>{/if}
              </div>
              <div class="act">
                {#if isOwn(g, me)}
                  <span class="muted small" title="Approval needs a second person">Your own request — another owner decides</span>
                {:else}
                  <label class="term">
                    <span class="sr-only">Days to grant</span>
                    <input type="number" min="1" max={g.days} value={term(g)} aria-invalid={!termHolds(g)} oninput={(e) => (terms[g.id] = e.currentTarget.valueAsNumber)} />
                    <span class="muted small">days</span>
                  </label>
                  <button class="btn" disabled={busy === g.id} onclick={() => decide(g, "deny")}>Deny</button>
                  <button class="btn primary" disabled={busy === g.id || !termHolds(g)} onclick={() => decide(g, "approve")}><Symbol name="check" size={14} />Approve</button>
                {/if}
              </div>
            </li>
          {/each}
        </ul>
        {#if active.length}
          <h3 class="sub">Active grants on your tables</h3>
          <ul class="rows">
            {#each active as g (g.id)}
              <li class="row">
                <div class="what">
                  <p><strong>{who(g)}</strong> reads <span class="mono">{ident(g.namespace, g.table)}</span> for <span class="chip">{g.purpose}</span></p>
                  <p class="muted small">{remaining(g["expires-at"])}{g["decided-by"] ? ` · approved by ${g["decided-by"]}` : ""}</p>
                  {#if rowError?.id === g.id}<p class="state denied small" role="alert">{rowError.message}</p>{/if}
                </div>
                <div class="act">
                  <button class="btn" disabled={busy === g.id} onclick={() => decide(g, "revoke")}>Revoke</button>
                </div>
              </li>
            {/each}
          </ul>
        {/if}
      </div>
    {/if}

    <div class="card">
      <h2 class="section-title">Your access</h2>
      {#if data && !data.mine.length}
        <p class="muted small">No grants yet. When an owner approves a request, it appears here.</p>
      {/if}
      <ul class="rows">
        {#each data?.mine ?? [] as g (g.id)}
          {@const live = remaining(g["expires-at"]) !== "expired"}
          <li class="row">
            <div class="what">
              <p><button class="link mono" onclick={() => onopen({ kind: "table", namespace: g.namespace, name: g.table })}>{ident(g.namespace, g.table)}</button> for <span class="chip">{g.purpose}</span></p>
              <p class="muted small">{g["decided-by"] ? `approved by ${g["decided-by"]}` : "approved"}{g.note ? ` — “${g.note}”` : ""}</p>
            </div>
            <span class={`state ${live ? "allowed" : "denied"}`}><Symbol name={live ? "check" : "xmark"} size={12} />{remaining(g["expires-at"])}</span>
          </li>
        {/each}
      </ul>
    </div>

    <form class="card ask" onsubmit={ask}>
      <h2 class="section-title">Ask for access</h2>
      {#if !purposes.length}
        <p class="muted">A grant holds for a purpose, and your credential attests none. An administrator adds purposes to a key or token.</p>
      {:else}
        <div class="fields">
          <label>
            <span>Table</span>
            <input type="text" class="mono" placeholder="namespace.table" bind:value={table} required aria-invalid={table !== "" && !target} />
          </label>
          <label>
            <span>Purpose</span>
            <select bind:value={purpose}>
              {#each purposes as p (p)}<option value={p}>{p}</option>{/each}
            </select>
          </label>
          <label>
            <span>For</span>
            <span class="days"><input type="number" min="1" max="3650" bind:value={days} required /> days</span>
          </label>
        </div>
        <label class="why">
          <span>Why <span class="muted">(the owners see this)</span></span>
          <textarea rows="2" maxlength="512" bind:value={reason} placeholder="What you will do with it"></textarea>
        </label>
        <div class="send">
          <button class="btn primary" type="submit" disabled={!target || !purpose}><Symbol name="key" size={14} />Ask</button>
          {#if asked}
            <p class="muted small" role="status">Sent. If <span class="mono">{asked}</span> exists, its owners will see your request; you will find it under Your access once approved.</p>
          {:else if askError}
            <p class="state denied small" role="alert">{askError}</p>
          {/if}
        </div>
      {/if}
    </form>
  {/if}
</section>

<style>
  .page {
    height: 100%;
    overflow: auto;
    padding: var(--s5) var(--s6) var(--s6);
    display: grid;
    gap: var(--s4);
    align-content: start;
    max-width: 820px;
  }
  h1 {
    margin: 0;
    font: 700 22px/1.2 var(--display);
  }
  header p {
    margin: 4px 0 0;
  }
  .sub {
    font: 600 13px/1.3 var(--font);
    margin: var(--s4) 0 var(--s2);
  }
  .rows {
    list-style: none;
    margin: 0;
    padding: 0;
  }
  .row {
    display: flex;
    gap: var(--s4);
    align-items: center;
    justify-content: space-between;
    padding: var(--s3) 0;
    border-top: 0.5px solid var(--separator);
  }
  .row:first-child {
    border-top: none;
  }
  .what p {
    margin: 0 0 2px;
  }
  .act {
    display: flex;
    gap: var(--s2);
    align-items: center;
    flex: none;
  }
  label.term {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .term input {
    width: 56px;
  }
  .chip {
    display: inline-block;
    padding: 0 7px;
    border-radius: 999px;
    background: var(--accent-soft);
    color: var(--accent-ink);
    font-weight: 500;
  }
  blockquote {
    margin: 6px 0 0;
    padding: 4px 10px;
    border-left: 2px solid var(--separator);
    color: var(--text);
  }
  .link {
    border: none;
    background: none;
    padding: 0;
    color: var(--accent-ink);
    cursor: pointer;
  }
  .link:hover {
    text-decoration: underline;
  }
  .small {
    font-size: 12px;
    margin: 0;
  }
  .fields {
    display: grid;
    grid-template-columns: 2fr 1fr auto;
    gap: var(--s3);
  }
  label {
    display: grid;
    gap: 4px;
  }
  label > span:first-child {
    font-size: 12px;
    color: var(--muted);
  }
  .days {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .days input {
    width: 64px;
  }
  input[type="number"],
  select {
    font: inherit;
    color: var(--text);
    background: var(--surface);
    border: 0.5px solid var(--separator);
    border-radius: var(--r-sm);
    padding: 5px 8px;
  }
  .why {
    margin-top: var(--s3);
  }
  .send {
    display: flex;
    gap: var(--s3);
    align-items: center;
    margin-top: var(--s3);
  }
  [aria-invalid="true"] {
    border-color: var(--denied);
  }
</style>
