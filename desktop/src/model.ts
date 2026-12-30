export type Preferences = { schema: 1; local_api_port: number; background: boolean; x_concurrency: number; updates: "notify" | "automatic"; resume_serving: boolean; serve_web: boolean; web_concurrency: number; web_browser_concurrency: number };

export const MAX_X_CONCURRENCY = 32;

export const WEB_CONCURRENCY_CHOICES = [0, 2, 4, 8, 12, 16] as const;
export function validWebConcurrency(n: number): boolean { return (WEB_CONCURRENCY_CHOICES as readonly number[]).includes(n); }

export const WEB_BROWSER_CONCURRENCY_CHOICES = [0, 1, 2, 3, 4] as const;
export function validWebBrowserConcurrency(n: number): boolean { return (WEB_BROWSER_CONCURRENCY_CHOICES as readonly number[]).includes(n); }
export type Account = {
  id: string;
  service: "x_read" | "reddit_read";
  concurrency: number;
  username?: string;
};
export type BrowserProfile = { id: string; browser: "chrome" | "firefox" | "safari"; label: string };
type ReadResult = { http: number; at: number; served: boolean; code?: number | null; gate?: boolean };
const xOperations = ["search", "profile", "post", "thread"] as const;
const redditOperations = ["search", "subreddit_search", "subreddit_listing", "post_info", "post_comments"] as const;
type Operation = typeof xOperations[number] | typeof redditOperations[number];
export type AccountHealth = {
  reads?: Partial<Record<Operation, ReadResult>> & {
    search_rest_until?: number;
    warmup_stage?: "cooloff" | "light_reads" | "graduated_search" | "seasoned";
    warmup_day?: number;
    day_reads?: number;
    day_limit?: number;
  };
  id: string;
  service: string;
  state?: string;
  in_flight?: number;
  rest_until?: string;
  last_error_code?: string;
  username?: string;
};
export type ServiceHealth = {
  kind?: string;
  state?: string;
  capacity?: number;
  in_flight?: number;
  last_error_code?: string;
  proof_modes?: string[];
  egress?: string;
  browser?: BrowserHealth;
};
export type BrowserHealth = {
  state?: string;
  reason?: string;
  capacity?: number;
  in_flight?: number;
  version?: string;
};
export type ClaudeStatus = { available: boolean; connected: boolean; pending: boolean; error?: string | null };

export type DispatchHealth = {
  missed_streak?: number;
  suspect_until?: string | null;
};
export type Snapshot = {
  local_api?: { available: boolean; running: boolean; ready: boolean; base_url?: string | null; claude_enabled: boolean };
  runtime_available: boolean;
  accounts_available: boolean;
  helper_available: boolean;
  paired: boolean;
  supervised: boolean;
  accounts: Account[];
  relay_halt_marker?: boolean;
  web_enabled?: boolean;
  web_restart_pending?: boolean;
  web_browser?: boolean;
  observation?: {
    state?: string;
    updated_at?: string;
    in_flight?: number;
    unresolved_attempts?: number;
    last_heartbeat_at?: string;
    last_heartbeat_ok_at?: string;
    dispatch_health?: DispatchHealth;
    missed_streak?: number;
    accounts?: AccountHealth[];
    services?: ServiceHealth[];
    drain_requested?: boolean;
    relay_halted?: boolean;
    relay_rest_until?: string;
    journal_full?: boolean;
    release?: string;
    latest_release?: string;
    update_available?: boolean;
    update_required?: boolean;
  } | null;
};
export const errorMessage = (code: unknown): string =>
  ({
    invalid_input: "Check the account ID, capacity and cookie values",
    runtime_unavailable: "The node or proof helper is missing from this build",
    accounts_unavailable:
      "This node build does not support account management yet",
    identity_mismatch: "This login belongs to a different account. Add it as a new account",
    duplicate_account: "This account is already connected under another local name. Use the existing entry, or remove it before adding a new name",
    command_failed:
      "The node could not complete that action. For pairing, check the website before requesting another code",
    command_timeout:
      "The action timed out. Check its status before trying again",
    already_running: "This app is already running the node",
    not_paired: "Pair this node first",
    login_busy: "Finish or cancel the current provider login first",
    login_failed: "Provider login did not complete. You can reconnect",
    claude_unavailable: "The bundled Claude runtime is missing or failed its integrity check",
    claude_login_failed: "Claude login did not complete. Reconnect using your subscription",
    api_unavailable: "The local model API is unavailable in this build",
    api_not_ready: "The local API did not become ready securely. Check its status before trying again",
    api_port_in_use: "The local port is unavailable. Choose another port or stop the service using it",
    api_process_exited: "The local API stopped before becoming ready. Check the bundled installation",
    autostart_unavailable: "Scarlett could not update the login setting. Check the current setting before trying again",
    mode_conflict: "Stop the other service before switching between network jobs and the local API",
    private_storage_unavailable:
      "Scarlett could not open its private local storage",
    browser_protected: "The browser or OS protected this profile. Approve access locally or paste the two X cookies",
    browser_busy: "Close the selected browser, then try importing again or use cookie paste",
    browser_invalid: "Scarlett could not read this cookie store safely. Use cookie paste",
    browser_no_x_session: "No complete X session was found in that profile. Sign in to X there or use cookie paste",
    browser_ambiguous: "This profile contains multiple X sessions. Paste the two cookies for the account you want",
    browser_unsupported: "This browser format is not supported on this device. Use cookie paste",
    windows_pending:
      "Native Windows runtime support is not available in this build",
  })[String(code)] ?? "Scarlett could not complete that action";
export function canStart(s: Snapshot): boolean {
  return (
    s.runtime_available &&
    s.helper_available &&
    s.accounts_available &&
    s.paired &&
    (s.accounts.length > 0 || s.web_enabled === true) &&
    !s.supervised &&
    !s.local_api?.running &&
    !externalRuntime(s)
  );
}

export function webServingNote(s: Snapshot): string {
  if (!s.web_restart_pending) return "";
  return s.web_enabled
    ? "Saved · stop and start the node to begin serving web pages. Accepted jobs finish before it stops"
    : "Saved · the node serves web pages until you stop and start it. Accepted jobs finish before it stops";
}
export function webServingSaved(enabled: boolean, running: boolean): string {
  if (running) return `Web pages turned ${enabled ? "on" : "off"}. Stop and start the node to apply it`;
  return enabled ? "Web pages turned on. The node serves them when it starts" : "Web pages turned off";
}

export function accountsEmptyText(s: Snapshot): string {
  return s.web_enabled === true
    ? "Web pages need no account. Connect an X or Reddit account to serve network jobs too"
    : "Connect an X or Reddit account to start serving work";
}
export function servingNote(s: Snapshot): string {
  return s.web_enabled === true
    ? "Serve web pages, and X and Reddit jobs with the accounts connected to this device"
    : "Serve X and Reddit jobs with the accounts connected to this device";
}

export type Metric = { value: string; note: string };
const webEntry = (s: Snapshot): ServiceHealth | undefined =>
  s.observation?.services?.find((v) => v.kind === "web");

function webOn(s: Snapshot): boolean | undefined {
  if (!nodeLive(s)) return s.web_enabled;
  const web = webEntry(s);
  if (web?.state === undefined) return undefined;

  if (s.observation?.journal_full === true) return web.egress !== undefined || web.browser !== undefined;
  return web.state !== "not_added";
}

const WEB_PAUSED: Record<string, string> = {
  relay_misuse: "Relay paused on this node",
  execution_uncertain: "Relay resting · resumes on its own",
  web_proxy_failed: "Proxy failed · retrying in a minute",
  prover_error: "Proof helper missing",
};
export function webServing(s: Snapshot): Metric {
  const on = webOn(s);
  if (on === undefined) return { value: "Unknown", note: "Waiting for node status" };
  if (!nodeLive(s))
    return on
      ? { value: "On", note: "Serves pages when the node runs" }
      : { value: "Off", note: "Turn on in Device settings" };
  if (!on)
    return { value: "Off", note: s.web_restart_pending ? "Stop and start the node to turn on" : "Turn on in Device settings" };
  const web = webEntry(s)!;
  if (s.observation?.drain_requested || s.observation?.state === "draining")
    return { value: "Paused", note: "Finishing accepted work" };
  if (s.observation?.journal_full === true) return { value: "Paused", note: "Receipt journal full" };
  if (web.state !== "configured" && web.state !== "ready" && web.state !== "exhausted")
    return { value: "Paused", note: WEB_PAUSED[web.last_error_code ?? ""] ?? "Not taking new pages" };
  return { value: "On", note: s.web_restart_pending ? "Stop and start the node to turn off" : "Serving on this device" };
}

export function availableWebSlots(s: Snapshot): number | undefined {
  const web = webEntry(s);
  const state = s.observation?.state;
  if (web?.capacity === undefined || web.in_flight === undefined || web.state === undefined || state === undefined) return undefined;
  if (state !== "running" || s.observation?.drain_requested || (web.state !== "configured" && web.state !== "ready")) return 0;
  return Math.max(0, web.capacity - web.in_flight);
}

const BROWSER_UNAVAILABLE: Record<string, Metric> = {
  disabled: { value: "Off", note: "Relay pages only on this device" },
  web_unavailable: { value: "Paused", note: "Waiting for web pages" },
  browser_downloading: { value: "Downloading", note: "Getting the browser ready" },
  memory_low: { value: "Unavailable", note: "Needs 8 GB of memory" },
  disk_low: { value: "Unavailable", note: "Not enough free disk space" },
  runtime_missing: { value: "Unavailable", note: "Browser runtime missing from this build" },
  runtime_invalid: { value: "Unavailable", note: "Browser runtime failed its check" },
  browser_download_failed: { value: "Unavailable", note: "Download failed · retrying" },
  browser_invalid: { value: "Unavailable", note: "Browser failed its check" },
  deps_missing: { value: "Unavailable", note: "System libraries missing" },
  sandbox_unavailable: { value: "Unavailable", note: "Browser sandbox unavailable" },
  helper_failed: { value: "Unavailable", note: "Browser failed · retrying shortly" },
};

export function hiddenBrowser(s: Snapshot): Metric {
  const on = webOn(s);
  if (on === undefined) return { value: "Unknown", note: "Waiting for node status" };
  if (!on) return { value: "Off", note: "Web pages are off" };
  if (!nodeLive(s))
    return s.web_browser === false ? BROWSER_UNAVAILABLE.disabled : { value: "Off", note: "Checked when the node runs" };
  const browser = webEntry(s)?.browser;
  if (browser?.state === "ready") {

    const pages = browser.capacity;
    return pages !== undefined && Number.isInteger(pages) && pages >= 1 && pages <= 4
      ? { value: "Ready", note: `${pages} ${pages === 1 ? "page" : "pages"} at once` }
      : { value: "Ready", note: "For pages behind bot checks" };
  }
  if (browser?.state === "unavailable")
    return BROWSER_UNAVAILABLE[browser.reason ?? ""] ?? { value: "Unavailable", note: "Browser not ready" };
  return { value: "Unknown", note: "Waiting for node status" };
}

function instant(value: unknown): number | undefined {
  if (typeof value !== "string") return undefined;
  const at = Date.parse(value);
  return Number.isFinite(at) && at > Date.UTC(2020, 0, 1) ? at : undefined;
}
function ago(ms: number): string {
  const seconds = Math.floor(Math.max(0, ms) / 1000);
  if (seconds < 10) return "Just now";
  if (seconds < 60) return `${seconds} s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.floor(minutes / 60);
  return hours < 48 ? `${hours} h ago` : `${Math.floor(hours / 24)} days ago`;
}

export const HEARTBEAT_LATE_MS = 60_000;

export function lastHeartbeat(s: Snapshot, now = Date.now()): Metric {
  if (!s.observation) return { value: "Unknown", note: "Waiting for node status" };
  const at = instant(s.observation.last_heartbeat_ok_at);
  if (!nodeLive(s)) {

    if (s.supervised) return { value: at === undefined ? "Unknown" : ago(now - at), note: "Waiting for node status" };
    return at === undefined ? { value: "—", note: "Sent while the node runs" } : { value: ago(now - at), note: "Node stopped" };
  }
  if (at === undefined) return { value: "Not yet", note: "Connecting to Scarlett" };
  return { value: ago(now - at), note: now - at <= HEARTBEAT_LATE_MS ? "Connected to Scarlett" : "Not reaching Scarlett · retrying" };
}
const timeLeft = (ms: number) => ms < 60_000 ? "under a minute" : `${Math.ceil(ms / 60_000)} min`;

export function missedJobs(s: Snapshot, now = Date.now()): Metric {
  if (!nodeLive(s))
    return s.supervised ? { value: "Unknown", note: "Waiting for node status" } : { value: "—", note: "Counted while the node runs" };
  const health = s.observation?.dispatch_health;
  const streak = health?.missed_streak ?? s.observation?.missed_streak;
  if (typeof streak !== "number" || !Number.isInteger(streak) || streak < 0)
    return { value: "Unknown", note: "Waiting for Scarlett" };
  const until = instant(health?.suspect_until);
  if (until !== undefined && until > now)
    return { value: String(streak), note: `In a row · fewer jobs here for ${timeLeft(until - now)}` };
  return streak > 0
    ? { value: String(streak), note: "In a row · the next job it takes clears this" }
    : { value: "0", note: "No recent misses" };
}
export function claudeStatusText(c: ClaudeStatus | undefined): string {
  if (!c) return "Checking the bundled Claude runtime";
  if (c.pending) return "Finish Claude login in your browser";
  if (c.connected) return "Claude subscription connected on this device";
  if (c.error) return errorMessage(c.error);
  return c.available
    ? "Claude subscription not connected"
    : "Claude login is unavailable in this build";
}
export function externalRuntime(s: Snapshot): boolean {
  return (
    !s.supervised &&
    (s.observation?.state === "running" || s.observation?.state === "draining")
  );
}
export function statusText(s: Snapshot): string {
  if (!s.runtime_available) return "Node not installed";
  if (!s.paired) return "Not paired";
  if (externalRuntime(s)) return "Running outside this app";
  if (!s.supervised) return "Stopped";
  if (s.observation?.state === "offline" || !s.observation)
    return "Waiting for node status";
  return s.observation.drain_requested
    ? "Paused · finishing accepted work"
    : "Running";
}
export function observedHealth(s: Snapshot, a: Account): AccountHealth | undefined {
  return s.observation?.accounts?.find(
    (h) => h.id === a.id && h.service === a.service &&
      (!a.username || !h.username || a.username.toLowerCase() === h.username.toLowerCase()),
  );
}
export const X_SESSION_EXPIRED =
  "X session expired or revoked. Re-import the account";

const X_STATES: Record<string, string> = {
  configured: "Warming up · checking login",
  auth_required: X_SESSION_EXPIRED,
  identity_unverified: "X identity not verified · waiting for a login check",
  duplicate_account: "Duplicate X account · shares quota with another entry · remove this local entry",
};
export const REDDIT_SESSION_EXPIRED =
  "Reddit session expired or revoked. Reconnect the account";
const REDDIT_STATES: Record<string, string> = {
  configured: "Configured · verified on next read",
  auth_required: REDDIT_SESSION_EXPIRED,
  identity_unverified: "Reddit identity not verified · waiting for a login check",
  duplicate_account: "Duplicate Reddit account · shares quota with another entry · remove this local entry",
};
export function accountTitle(s: Snapshot, a: Account): string {
  const provider = a.service === "reddit_read" ? "Reddit" : "X";
  const username = a.username ?? observedHealth(s, a)?.username;
  return username ? `${provider} · @${username} · ${a.id}` : `${provider} · ${a.id}`;
}
export function accountHealth(s: Snapshot, a: Account): string {
  const state = observedHealth(s, a)?.state;
  if (!state) return "Configured · access not verified";
  if (!nodeLive(s) && state !== "auth_required") return "Configured · access not verified";
  if (state === "ready") return "Login verified";
  if (state === "exhausted") return "Temporarily unavailable";
  if (a.service === "x_read") return X_STATES[state] || state.replaceAll("_", " ");
  if (a.service === "reddit_read") return REDDIT_STATES[state] || state.replaceAll("_", " ");
  return state.replaceAll("_", " ");
}

function nodeLive(s: Snapshot): boolean {
  return s.observation?.state === "running" || s.observation?.state === "draining";
}
export const JOURNAL_FULL =
  "Receipt journal full · waiting for receipts to clear before taking new work";

export function journalNote(s: Snapshot): string {
  return nodeLive(s) && s.observation?.journal_full === true ? JOURNAL_FULL : "";
}
export type UpdateNotice = { level: "required" | "available"; latest: string; text: string };

export function updateNotice(s: Snapshot): UpdateNotice | null {
  const o = s.observation;
  const latest = o?.latest_release;
  if (typeof latest !== "string" || !/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(latest)) return null;
  if (o?.update_required === true)
    return { level: "required", latest, text: `Update required · this version no longer receives new jobs. Install Scarlett Node ${latest} to keep earning` };
  if (o?.update_available === true)
    return { level: "available", latest, text: `Scarlett Node ${latest} is available · update soon, older versions stop receiving jobs` };
  return null;
}
export function needsXReimport(s: Snapshot, a: Account): boolean {
  return a.service === "x_read" && observedHealth(s, a)?.state === "auth_required";
}
export function needsRedditReconnect(s: Snapshot, a: Account): boolean {
  return a.service === "reddit_read" && observedHealth(s, a)?.state === "auth_required";
}

export function statusPredates(s: Snapshot, since: number): boolean {
  return !(Date.parse(s.observation?.updated_at ?? "") > since);
}

export function relayState(s: Snapshot): "halted" | "resume_saved" | "" {
  if (s.relay_halt_marker) return "halted";
  return s.observation?.relay_halted === true ? "resume_saved" : "";
}
function serviceProofModes(s: Snapshot, kind: "x_read" | "reddit_read"): string {
  if (!nodeLive(s)) return "";
  if (!s.accounts.some((a) => a.service === kind)) return "";
  const service = s.observation?.services?.find((v) => v.kind === kind);
  if (!service) return "";
  if (service.proof_modes?.includes("relay")) return "Relay";
  if (relayState(s)) return "Relay paused";
  return s.observation?.relay_rest_until ? "Relay resting" : "Relay unavailable";
}

export function xProofModes(s: Snapshot): string {
  return serviceProofModes(s, "x_read");
}

export function proofModesChip(s: Snapshot): string {
  const x = serviceProofModes(s, "x_read");
  const reddit = serviceProofModes(s, "reddit_read");
  if (x && reddit) return x === reddit ? `X and Reddit proofs · ${x}` : `X proofs · ${x} · Reddit proofs · ${reddit}`;
  if (x) return `X proofs · ${x}`;
  if (reddit) return `Reddit proofs · ${reddit}`;
  return "";
}
export function drainingAccounts(s: Snapshot): AccountHealth[] {
  return (s.observation?.accounts ?? []).filter(
    (health) =>
      !s.accounts.some((a) => a.id === health.id && a.service === health.service) &&
      (health.state === "draining" || (health.in_flight ?? 0) > 0),
  );
}
export function validId(id: string): boolean {
  return /^[a-z0-9_-]{1,32}$/.test(id) && id !== "legacy";
}

export type XLoginStatus = { status: "pending" | "updated" | "cancelled" | "error"; id?: string; code?: string; challenge_id?: string; method?: string; destination?: string; expires_at?: string; retry_after?: number };
export function xLoginMessage(result: XLoginStatus): string {
 if (result.status === "updated") return "X account verified and saved on this device";
 if (result.status === "cancelled") return "X login cancelled";
 if (result.status === "pending") return `Enter the verification code${result.destination ? ` sent to ${result.destination}` : ""}. This login expires at ${new Date(result.expires_at || "").toLocaleTimeString()}`;
 return ({restart_login:"This login expired or was restarted. Start a new login",cooldown:`X requested a cooldown${result.retry_after ? ` of ${result.retry_after} seconds` : ""}. Wait before starting another login`,verification_failed:"X could not verify the requested account. Your saved session was kept",account_changed:"The account changed during login. Your saved session was kept",duplicate_account:errorMessage("duplicate_account"),identity_mismatch:"This login belongs to a different X account. Add it as a new account",runtime_unavailable:"Browser login is unavailable in this build. Use browser import or cookie paste",login_busy:"Another X login is already running",invalid_input:"Check the local account ID, username and verification code"} as Record<string,string>)[result.code || ""] || "X login could not finish. Your saved session was kept";
}

export function readSucceeded(r: ReadResult): boolean {
  return r.served && !r.code && !r.gate && r.http >= 200 && r.http < 300;
}

function latestRedditRead(reads?: AccountHealth["reads"]): ReadResult | undefined {
  let latest: ReadResult | undefined;
  for (const op of redditOperations) {
    const r = reads?.[op];
    if (r && (!latest || r.at >= latest.at)) latest = r;
  }
  return latest;
}

export function searchSummary(s: Snapshot, waiting: ReadonlyMap<string, number>): string {
  if (!s.accounts_available || !nodeLive(s)) return "";
  const groups: string[] = [];
  for (const service of ["x_read", "reddit_read"] as const) {
    const accounts = s.accounts.filter(a => a.service === service);
    if (!accounts.length) continue;
    let succeeded = 0, failed = 0;
    for (const account of accounts) {
      if (waiting.has(`${service}:${account.id}`)) continue;
      const reads = observedHealth(s, account)?.reads;
      const result = service === "x_read" ? reads?.search : latestRedditRead(reads);
      if (!result) continue;
      if (readSucceeded(result)) succeeded++;
      else failed++;
    }
    const unknown = accounts.length - succeeded - failed;
    const noun = service === "x_read" ? "X last search" : "Reddit last read";
    groups.push(`${noun} this session · ${succeeded} succeeded · ${failed} failed · ${unknown} untested`);
  }
  return groups.join("\n");
}

function readReason(r: ReadResult): string {
  if (r.code === 64) return "X reported suspension (code 64)";
  if (r.code === 326) return "X locked the account (code 326)";
  if (r.gate) return "X denied search for a suspended account";
  if (readSucceeded(r)) return "Succeeded";
  if (!r.http) return "No verified response";
  if (r.http === 429) return "Rate limited";
  if (r.http === 401) return "Authentication failed";
  if (r.http === 403) return "Access denied";
  if (r.http === 404) return "Not found · cause unknown";
  if (r.http >= 500) return "Server error";
  return "Read failed";
}

export type RedditLoginStatus = {
  status: "pending" | "updated" | "cancelled" | "error";
  id?: string;
  username?: string;
  code?: string;
  challenge_id?: string;
  method?: string;
  expires_at?: string;
  retry_after?: number;
};
export type RedditBatchAccount = {
  id: string;
  state: "pending" | "challenge" | "success" | "failed";
  username?: string;
  error_code?: string;
  challenge_id?: string;
  method?: string;
  expires_at?: string;
};
export type RedditBatchResponse = {
  status: "idle" | "active" | "challenge" | "completed" | "cancelled" | "error";
  code?: string;
  current_id?: string;
  accounts: RedditBatchAccount[];
};
export function redditBatchStateLabel(state: RedditBatchAccount["state"]): string {
  switch (state) {
    case "pending":
      return "Pending";
    case "challenge":
      return "Waiting for challenge";
    case "success":
      return "Successful";
    case "failed":
      return "Failed";
  }
}
export function redditLoginMessage(result: RedditLoginStatus): string {
  if (result.status === "updated") {
    return result.username
      ? `Connected Reddit · @${result.username} · ${result.id ?? ""}`.trim()
      : "Reddit account connected";
  }
  if (result.status === "cancelled") return "Reddit sign-in cancelled";
  if (result.status === "pending") {
    return result.method === "totp"
      ? "Enter the 2FA code from your authenticator, then continue"
      : "Complete the Reddit challenge in the open browser window, then continue";
  }
  switch (result.code) {
    case "browser_closed":
      return "The browser window was closed before sign-in finished. Start again to resume the profile";
    case "identity_mismatch":
      return "This login belongs to a different Reddit account. Existing sessions were kept";
    case "duplicate_account":
      return "This Reddit account is already connected under another local ID";
    case "verification_failed":
      return "Reddit session verification failed through the sticky proxy";
    case "cooldown":
      return "Reddit rate-limited sign-in. Wait before trying again";
    case "route_unavailable":
      return "Configure Webshare or Decodo for Reddit before signing in";
    case "route_conflict":
      return "Another account uses this proxy session. Choose a different local ID";
    case "full":
      return "You already have 100 Reddit accounts on this device";
    case "account_changed":
      return "The account or route changed. Check the local ID and sign in again";
    default:
      return errorMessage(result.code ?? "login_failed");
  }
}
export function readHealth(s: Snapshot, a: Account) {
  const rows: { label: string; detail: string; tone: string }[] = [];
  const h = observedHealth(s, a);
  if (!nodeLive(s) || !h) return rows;
  const until = Date.parse(h.rest_until ?? "");
  if (until > Date.now())
    rows.push({label: "Cooldown", detail: "Until " + new Date(until).toLocaleString(), tone: "warn"});
  if (h.last_error_code)
    rows.push({label: "Last error", detail: h.last_error_code.replaceAll("_", " "), tone: "warn"});
  const searchUntil = (h.reads?.search_rest_until ?? 0) * 1000;
  if (a.service === "x_read" && searchUntil > Date.now())
    rows.push({ label: "Search paused", detail: "Until " + new Date(searchUntil).toLocaleString(), tone: "warn" });
  if (a.service === "x_read" && h.reads?.warmup_stage) {
    const stage = h.reads.warmup_stage;
    const day = h.reads.warmup_day ?? 1;
    const used = h.reads.day_reads ?? 0;
    const limit = h.reads.day_limit ?? 0;
    if (stage === "cooloff")
      rows.push({ label: "Warm-up", detail: "Settling after login · starts light reads after 4 hours", tone: "muted" });
    else if (stage === "light_reads")
      rows.push({ label: "Warm-up", detail: `Day ${day} · profiles, posts and threads only · ${used}/${limit} today`, tone: "muted" });
    else if (stage === "graduated_search")
      rows.push({ label: "Warm-up", detail: `Day ${day} · graduated search · ${used}/${limit} today`, tone: "muted" });
    else if (stage === "seasoned" && limit > 0)
      rows.push({ label: "Daily budget", detail: `${used}/${limit} reads today`, tone: "muted" });
  }
  if (a.service === "reddit_read" && !latestRedditRead(h.reads)) {
    rows.push({label: "Reads", detail: "No response recorded this session", tone: "muted"});
    return rows;
  }
  for (const op of a.service === "x_read" ? xOperations : redditOperations) {
    const r = h.reads?.[op];
    const label = op[0].toUpperCase() + op.slice(1).replaceAll("_", " ");
    if (!r) {
      if (a.service === "x_read" && op === "search") rows.push({label, detail: "No response recorded this session", tone: "muted"});
      continue;
    }
    const response = r.http ? " · HTTP " + r.http : "";
    const time = new Date(r.at * 1000).toLocaleString();
    rows.push({label, detail: readReason(r) + response + " · " + time,
      tone: r.code || r.gate ? "down" : readSucceeded(r) ? "up" : "warn"});
  }
  return rows;
}
