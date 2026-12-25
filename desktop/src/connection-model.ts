import { observedHealth, readSucceeded, type Account, type Snapshot } from "./model.ts";

export type Service = "reddit_read" | "x_read" | "web";
export type Route = {
  service: Service;
  id: string;
  number: number;
  uk: boolean;
  kind: string;
  second?: string;
  override: boolean;
  saved: boolean;
  conflict: string;
};
export type FileRow = { name?: string; index: number; route: Route; result: string };
export type Report = { routes: Route[]; files: FileRow[]; batch: number; result: string; changed: number };
export type Request =
  | { action: "routes" | "pick" | "plan_repair" }
  | { action: "reddit_start"; id: string; reconnect: boolean }
  | { action: "reddit_finish"; id: string }
  | { action: "discard"; batch: number }
  | { action: "import" | "repair"; batch: number; index: number }
  | { action: "preview" | "save"; service: Service; endpoint: string; second?: string; keep?: string; keepSecond?: string; direct: boolean; uk: boolean };
export function provider(s: string) {
  return s === "reddit_read" ? "Reddit" : s === "x_read" ? "X" : s === "web" ? "Web pages" : "Unknown";
}
export function webshareEndpoint(raw: string) {
  try {
    return new URL(raw).hostname.replace(/\.$/, "") === "p.webshare.io";
  } catch {
    return false;
  }
}
export function routeText(r?: Route) {
  if (!r) return "Unknown";
  if (r.kind === "unknown") return "Unknown";
  if (r.kind === "decodo") return "Decodo";
  return r.kind === "webshare"
    ? "WS " + (r.number || "Rotate")
    : r.kind === "direct"
      ? "Direct"
      : r.kind === "custom"
        ? "Proxy"
        : "Unknown";
}
export function providerName(kind?: string) {
  switch (kind) {
    case "webshare": return "Webshare";
    case "decodo": return "Decodo";
    case "direct": return "Direct";
    case "custom": return "Custom proxy";
    default: return "Unknown";
  }
}
export function providerOrder(mode: string, base?: Route) {
  if (mode === "both") return base?.kind === "decodo" ? ["decodo", "webshare"] : ["webshare", "decodo"];
  return mode === "direct" ? [] : [mode];
}
export function routeDescription(r?: Route) {
  if (r?.second) return providerName(r.kind) + " + " + providerName(r.second);
  if (r?.kind !== "webshare") return routeText(r);
  const location = r.uk ? " · United Kingdom" : "";
  const assignment = r.number ? "Session " + r.number : r.service === "web" ? "Hostname" : "Rotating";
  return "Webshare" + location + " · " + assignment;
}
export function routeSource(r?: Route) {
  if (!r) return "Unknown";
  return r.override ? "Saved override" : "Service default";
}
// Codex and X accept 32 accounts per device; Reddit accepts 100 (accounts.go).
export const accountLimit = (s: string) => (s === "reddit_read" ? 100 : 32);
export const keyOf = (a: { service: string; id: string }) => a.service + ":" + a.id;
export function suggest(s: string, accounts: Account[], routes: Route[]) {
  const saved = accounts.filter((a) => a.service === s);
  const limit = accountLimit(s);
  if (saved.length >= limit) return "";
  for (let n = 1; n <= limit; n++) {
    const id = s[0] + String(n).padStart(2, "0");
    if (
      !saved.some((a) => a.id === id) &&
      !routes.some((r) => r.service === s && r.id === id && (r.conflict || r.saved))
    )
      return id;
  }
  return "";
}
export function accountRow(s: Snapshot, a: Account, waiting: boolean, route?: Route) {
  const h = observedHealth(s, a);
  const active = !waiting && ["running", "draining"].includes(s.observation?.state ?? "");
  const name = a.username || h?.username;
  const label = name ? (a.service === "reddit_read" ? "u/" : "@") + name : a.id;
  const warm = active && !!h?.reads?.warmup_stage && h.reads.warmup_stage !== "seasoned";
  let status = "Checking";
  if (!waiting) {
    if (h?.state === "auth_required") status = "Expired";
    else if (!active) status = "Saved";
    else if (h?.state === "unreachable") status = "Unavailable";
    else if (h?.state === "identity_unverified") status = "Unverified";
    else if (h?.state === "duplicate_account") status = "Duplicate";
    else if ((h?.in_flight ?? 0) > 0) status = "In use";
    else if (h?.reads?.warmup_stage === "cooloff") status = "Warm-up";
    else if (h?.state === "exhausted") status = "Resting";
    else if (warm) status = "Warm-up";
    else if (h?.state === "ready") status = "Ready";
  }
  const reads = active ? h?.reads : undefined;
  const results = reads
    ? [
        reads.search,
        reads.profile,
        reads.post,
        reads.thread,
        reads.subreddit_search,
        reads.subreddit_listing,
        reads.post_info,
        reads.post_comments,
      ]
        .filter((x) => !!x)
        .sort((a, b) => b.at - a.at)
    : [];
  const latest = results[0];
  const issues = results.filter((r) => !readSucceeded(r)).length;
  const failed = !!latest && !readSucceeded(latest);
  const needsLogin = ["Expired", "Duplicate", "Unverified"].includes(status);
  const attention = needsLogin || status === "Unavailable" || !!route?.conflict || issues > 0;
  return {
    a,
    key: keyOf(a),
    label,
    status,
    waiting,
    attention,
    warm,
    route,
    latest,
    failed,
    issues,
    search404:
      a.service === "x_read" && reads?.search?.http === 404 && !reads.search.gate && !reads.search.code,
    needsLogin,
  };
}
export function importLabel(result: string) {
  return (
    (
      {
        eligible: "Ready to verify",
        repaired: "Verified and saved",
        running: "Stop the node first",
        duplicate: "Duplicate account",
        failed: "Verification failed",
        full: "Service full",
        invalid: "Invalid session",
        unreadable: "Check file access",
        taken: "ID in use",
        changed: "Changed since review",
        conflict: "Route conflict",
        connected: "Connected",
        working: "Verifying…",
        check: "Check registry before retrying",
      } as Record<string, string>
    )[result] || "Check account"
  );
}
