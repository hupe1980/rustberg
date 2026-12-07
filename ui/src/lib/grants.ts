// Turning grants into the words the Access page uses, kept out of the component so they are tested.
import type { TableGrant } from "./api";

/** `crm.people` → `{ namespace: ["crm"], name: "people" }`; the last segment is the table. */
export function parseTable(text: string): { namespace: string[]; name: string } | null {
  const parts = text
    .trim()
    .split(".")
    .map((p) => p.trim());
  if (parts.length < 2 || parts.some((p) => !p)) return null;
  return { namespace: parts.slice(0, -1), name: parts[parts.length - 1]! };
}

/** How long a grant has left, as a person would say it. */
export function remaining(expiresAt: string | undefined, now = Date.now()): string {
  if (!expiresAt) return "not yet approved";
  const ms = Date.parse(expiresAt) - now;
  if (ms <= 0) return "expired";
  const hours = ms / 3_600_000;
  if (hours < 1) return "less than an hour left";
  if (hours < 48) return `${Math.floor(hours)} h left`;
  return `${Math.floor(hours / 24)} days left`;
}

/** Who asked, as policy names them. */
export const who = (g: TableGrant) => `${g.principal.kind === "api_key" ? "API key" : "User"} ${g.principal.id}`;

/** A request is the caller's own: approving it is refused, so the page does not offer it. */
export const isOwn = (g: TableGrant, me: { id: string; principal_type: string } | undefined) =>
  !!me && g.principal.id === me.id && (g.principal.kind === "api_key") === (me.principal_type === "api_key");
