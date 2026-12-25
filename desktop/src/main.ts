import { listen } from "@tauri-apps/api/event";
import "./styles.css";
import { layout, revealControl } from "./layout.ts";
import { api } from "./api.ts";
import { scheduleXLoginExpiry } from "./x-login-expiry.ts";
import { accountRemovalConfirmation } from "./account-removal.ts";
import { relayResumeConfirmation } from "./relay-resume.ts";
import { failureNotice, updatedBanner, updateSummary, updateToast, validVersion, type UpdateAction, type UpdateStatus } from "./update.ts";
import { availableNetworkSlots, diagnosticsNote, localCapacity, renderDiagnostics, webPagesServed, xDiagnostics, type Diagnostics } from "./diagnostics.ts";
import {
  accountHealth,
  readHealth,
  searchSummary,
  accountTitle,
  validWebConcurrency,
  validWebBrowserConcurrency,
  canConnectCodex,
  canStart,
  claudeStatusText,
  codexNote,
  errorMessage,
  statusText,
  externalRuntime,
  drainingAccounts,
  journalNote,
  needsXReimport,
  needsRedditReconnect,
  relayState,
  statusPredates,
  MAX_X_CONCURRENCY,
  proofModesChip,
  xLoginMessage,
  webServingNote,
  webServingSaved,
  accountsEmptyText,
  servingNote,
  webServing,
  availableWebSlots,
  hiddenBrowser,
  lastHeartbeat,
  missedJobs,
  type Metric,
  type XLoginStatus,
  type Account,
  redditBatchStateLabel,
  redditLoginMessage,
  type RedditLoginStatus,
  type RedditBatchResponse,
  type Preferences,
  type ClaudeStatus,
  type Snapshot,
} from "./model.ts";
const app = document.querySelector<HTMLDivElement>("#app")!;
app.innerHTML = layout;
const $ = <T extends HTMLElement = HTMLElement>(id: string) =>
  document.getElementById(id) as T;
const restoreAccountFocus = (account: Account) => {
  const title = document.getElementById(`account-${account.service}-${account.id}`);
  const remove = title?.closest(".account-row")?.querySelector<HTMLButtonElement>("button[data-remove]");
  (remove ?? $("accounts-heading")).focus();
};
const confirmRemoval = accountRemovalConfirmation({
  dialog: $<HTMLDialogElement>("remove-account-dialog"),
  heading: $("remove-account-heading"),
  cancel: $<HTMLButtonElement>("remove-account-cancel"),
  confirm: $<HTMLButtonElement>("remove-account-confirm"),
  restoreFocus: restoreAccountFocus,
});
const relayResume = relayResumeConfirmation({
  banner: $("relay-banner"),
  resume: $("relay-resume"),
  confirm: $("relay-confirm"),
  cancel: $("relay-cancel"),
  prompt: $("relay-confirm-detail"),
  onConfirm: () => {
    void act(() => api.resumeRelay(), "Relay resume saved").then(() => {
      // The buttons are gone once the resume is saved; keep keyboard focus in the banner.
      if ($("relay-resume").hidden && !$("relay-banner").hidden) $("relay-detail").focus();
    });
  },
});
let snapshot: Snapshot | undefined;
let claudeStatus: ClaudeStatus | undefined;
let diagnostics: Diagnostics | undefined;
let diagnosticsPolling = false;
let busy = false;
let polling: Promise<void> | undefined;
let mutationEpoch = 0;
let claudePolling = false;
let browserProfilesAvailable = false;
let preferencesAvailable = false;
// The saved settings the form does not edit (update mode, resume on launch,
// web pages).
let savedPreferences: Preferences | undefined;
let updateStatus: UpdateStatus | undefined;
let updatePolling = false;
let acknowledged = false;
let autostartAvailable = false;
// The X account being re-imported through the form below, if any, and the
// form values it replaced.
let reimport: { id: string; id_before: string; capacity_before: string } | undefined;
// When each X re-import finished. Until the node writes a newer status, its
// account state predates the new session.
const reimported = new Map<string, number>();
const REIMPORTED =
  "X account re-imported. The node checks the new login before it serves work";
let redditReconnect: { id: string; id_before: string } | undefined;
const REDDIT_RECONNECTED =
  "Reddit account reconnected. The node checks the new login before it serves work";
const setText = (el: HTMLElement, text: string) => {
  // Live regions re-announce on every write; only write changes.
  if (el.textContent !== text) el.textContent = text;
};
// A tile whose note changes with its value; the note element is `${id}-note`.
const setMetric = (id: string, metric: Metric) => {
  setText($(id), metric.value);
  setText($(`${id}-note`), metric.note);
};
const notice = (text: string, error = false) => {
  const n = $("notice");
  n.textContent = text;
  n.hidden = !text;
  n.className = error ? "notice error" : "notice";
};
const requestQuit = () => {
  void api.quit().catch((error) => notice(errorMessage(error), true));
};
$("quit").addEventListener("click", requestQuit);
// WebView2 can retain accelerator input while a web control has focus.
// Delegate to the same native drain handler used by the menu and tray.
document.addEventListener("keydown", (event) => {
  if ((event.ctrlKey || event.metaKey) && !event.altKey && !event.shiftKey && event.key.toLowerCase() === "q") {
    event.preventDefault();
    if (!event.repeat) requestQuit();
  }
}, true);
function render(s: Snapshot) {
  snapshot = s;
  const accounts = s.accounts.filter((a) => a.service === "x_read" || a.service === "reddit_read");
  const draining = drainingAccounts(s).filter((a) => a.service === "x_read" || a.service === "reddit_read");
  setText($("diagnostics-capacity"), localCapacity(s));
  setText($("metric-accounts"), s.accounts_available ? String(accounts.length) : "Unknown");
  setText($("metric-capacity"), String(availableNetworkSlots(s) ?? "Unknown"));
  setText($("metric-jobs"), String(s.observation?.in_flight ?? "Unknown"));
  setText($("metric-pending"), String(s.observation?.unresolved_attempts ?? "Unknown"));
  setMetric("metric-web", webServing(s));
  setText($("metric-web-capacity"), String(availableWebSlots(s) ?? "Unknown"));
  setMetric("metric-browser", hiddenBrowser(s));
  setMetric("metric-heartbeat", lastHeartbeat(s));
  setMetric("metric-missed", missedJobs(s));
  $("accounts-empty").hidden = accounts.length > 0 || draining.length > 0;
  setText($("accounts-empty"), accountsEmptyText(s));
  $("x-profile").toggleAttribute("disabled", busy || !browserProfilesAvailable);
  $("x-consent").toggleAttribute("disabled", busy || !browserProfilesAvailable);
  $("x-import").toggleAttribute("disabled", busy || !s.accounts_available || !browserProfilesAvailable || !$<HTMLSelectElement>("x-profile").value || !$<HTMLInputElement>("x-consent").checked);
  for (const id of ["background", "saved-api-port", "x-concurrency", "web-concurrency"]) $(id).toggleAttribute("disabled", busy || !preferencesAvailable);
  // A device whose browser is off (Windows in this release) has no browser pages to set.
  $("web-browser-concurrency").toggleAttribute("disabled", busy || !preferencesAvailable || s.web_browser === false);
  $("preferences-form").querySelector("button")!.toggleAttribute("disabled", busy || !preferencesAvailable);
  $("autostart").toggleAttribute("disabled", busy || !autostartAvailable);
  $("serve-web").toggleAttribute("disabled", busy || !preferencesAvailable);
  const webNote = webServingNote(s);
  setText($("web-note"), webNote);
  $("web-note").hidden = !webNote;
  const local = s.local_api;
  setText($("api-summary"), !local?.available ? "Unavailable" : local.running ? (local.ready ? "Ready" : "Not ready") : "Stopped");
  $("api-status").textContent = local?.running ? `${local.ready ? "Ready" : "Not ready"} · ${local.base_url ?? ""} · ${local.claude_enabled ? "Codex and Claude" : "Codex"}` : local?.available ? "Stopped · listens only on this device" : "Local API controls are unavailable in this build";
  $("api-start").toggleAttribute("disabled", busy || !local?.available || local.running || s.supervised || externalRuntime(s));
  $("api-stop").toggleAttribute("disabled", busy || !local?.running);
  $("api-show-key").toggleAttribute("disabled", busy || !local?.available);
  $("api-port").toggleAttribute("disabled", busy || !!local?.running);
  const claude = claudeStatus;
  setText($("claude-status"), claudeStatusText(claude));
  $("claude-connect").toggleAttribute("disabled", busy || !claude?.available || !!claude?.pending || !!claude?.connected);
  $("claude-cancel").hidden = !claude?.pending;
  $("claude-cancel").toggleAttribute("disabled", busy);
  $("claude-disconnect").toggleAttribute("disabled", busy || !claude?.available || !!claude?.pending);
  $("claude-mode").toggleAttribute("disabled", busy || !!local?.running || !!claude?.pending);
  $("claude-key").toggleAttribute("disabled", busy || !!local?.running || !!claude?.pending);
  $("api-start").toggleAttribute("disabled", busy || !local?.available || local.running || s.supervised || externalRuntime(s) || !!claude?.pending);
  const relay = relayState(s);
  const banner = $("relay-banner");
  banner.hidden = !relay;
  banner.className = relay === "halted" ? "relay-banner danger" : "relay-banner";
  banner.setAttribute("role", relay === "halted" ? "alert" : "status");
  setText(
    $("relay-detail"),
    relay === "halted"
      ? "The verifier sealed a request this node did not authorize, so the node stopped serving keyed relay. MPC-TLS work continues. Check with the operator before resuming."
      : "Resume saved. Waiting for the node to confirm relay is available again.",
  );
  relayResume.render(relay === "halted");
  renderUpdate(s);
  $("relay-resume").toggleAttribute("disabled", busy);
  $("relay-confirm").toggleAttribute("disabled", busy);
  const proofs = proofModesChip(s);
  $("x-proofs").hidden = !proofs;
  $("x-proofs").textContent = proofs;
  $("status").textContent = statusText(s);
  $("status-dot").dataset.tone = s.observation?.drain_requested || s.observation?.state === "draining"
    ? "paused" : s.observation?.state === "running" ? "running" : "stopped";
  $("runtime-note").textContent = !s.runtime_available
    ? "This build needs the packaged node and proof helper"
    : !s.accounts_available
      ? "Account management needs the newer native node release"
      : !s.helper_available
        ? "The proof helper is missing. New work is disabled"
        : local?.running
          ? "Quit and reopen Scarlett before starting X or Reddit network jobs"
          : journalNote(s) || servingNote(s);
  $("start").toggleAttribute("disabled", busy || !canStart(s));
  const controllable = s.supervised || externalRuntime(s);
  const paused = s.observation?.drain_requested;
  $("start").hidden = controllable;
  $("pause").hidden = !controllable || paused === true;
  $("resume").hidden = !controllable || paused === false;
  $("stop").hidden = !s.supervised;
  for (const name of ["pause", "resume"])
    $(name).toggleAttribute(
      "disabled",
      busy || (!s.supervised && !externalRuntime(s)),
    );
  $("stop").toggleAttribute("disabled", busy || !s.supervised);
  $("pair-form").hidden = s.paired;
  $("pair-section").hidden = s.paired;
  $("pair-form")
    .querySelector("button")!
    .toggleAttribute("disabled", busy || !s.runtime_available);
  $("work").textContent = s.observation
    ? `${s.observation.in_flight ?? 0} jobs in flight · ${s.observation.unresolved_attempts ?? 0} attempts awaiting reconciliation`
    : "";
  if (reimport && !s.accounts.some((a) => a.service === "x_read" && a.id === reimport?.id))
    endReimport();
  if (redditReconnect && !s.accounts.some((a) => a.service === "reddit_read" && a.id === redditReconnect?.id))
    endRedditReconnect();
  for (const [id, at] of reimported)
    if (!statusPredates(s, at)) reimported.delete(id);
  const summary = searchSummary(s, reimported);
  setText($("search-summary"), summary);
  $("search-summary").hidden = !summary;
  // Rows are rebuilt off-screen and swapped in only when they changed, so the
  // 3 s poll does not drop keyboard focus or a click that is in progress.
  const rows = document.createElement("div");
  for (const a of accounts) {
    const row = document.createElement("div");
    row.className = "account-row";
    row.dataset.account = `${a.service}:${a.id}:${a.concurrency}`;
    const text = document.createElement("div");
    text.className = "account-copy";
    const mark = document.createElement("span");
    mark.className = "provider-mark";
    mark.setAttribute("aria-hidden", "true");
    mark.textContent = a.service === "x_read" ? "X" : a.service === "reddit_read" ? "R" : "C";
    const title = document.createElement("strong");
    title.id = `account-${a.service}-${a.id}`;
    title.textContent = accountTitle(s, a);
    const state = document.createElement("p");
    const waiting = reimported.has(`${a.service}:${a.id}`);
    const expiredX = !waiting && needsXReimport(s, a);
    const expiredReddit = !waiting && needsRedditReconnect(s, a);
    state.textContent = waiting ? "Waiting for the node to check the new login" : accountHealth(s, a);
    text.append(title, state);
    if (!waiting) {
      for (const { label, detail, tone } of readHealth(s, a)) {
        const line = document.createElement("p");
        line.className = "read-health";
        const badge = document.createElement("b");
        badge.dataset.tone = tone;
        badge.textContent = label;
        line.append(badge, " ", detail);
        text.append(line);
      }
    }
    const actions = document.createElement("div");
    actions.className = "actions";
    if (expiredX || expiredReddit) {
      const again = document.createElement("button");
      again.type = "button";
      again.textContent = expiredReddit ? "Reconnect Reddit account" : "Import X account again";
      // Several rows can offer this; the row title tells them apart.
      again.setAttribute("aria-describedby", title.id);
      again.disabled = busy;
      again.addEventListener("click", () => expiredReddit ? startRedditReconnect(a) : startReimport(a));
      actions.append(again);
    }
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "quiet";
    remove.textContent = "Remove";
    remove.disabled = busy;
    remove.dataset.remove = "";
    remove.setAttribute("aria-describedby", title.id);
    remove.addEventListener("click", () => {
      if (busy) return;
      void confirmRemoval(a).then((confirmed) => {
        if (confirmed)
          void act(
            () => api.remove(a.service, a.id),
            "Account removed from the saved list. The node stops new work for it when it picks up the change; accepted jobs can finish. Saved credentials remain on this device",
          ).finally(() => restoreAccountFocus(a));
      });
    });
    actions.append(remove);
    row.append(mark, text, actions);
    rows.append(row);
  }
  for (const health of draining) {
    const row = document.createElement("div");
    row.className = "account-row";
    const text = document.createElement("p");
    text.textContent = `${health.service === "codex" ? "Codex" : health.service === "reddit_read" ? "Reddit" : "X"} · ${health.id} · removed from new work · ${health.in_flight ?? 0} jobs finishing`;
    row.append(text);
    rows.append(row);
  }
  if (rows.innerHTML !== $("accounts").innerHTML)
    $("accounts").replaceChildren(...rows.childNodes);
  const xCount = accounts.filter((a) => a.service === "x_read").length;
  const redditCount = accounts.filter((a) => a.service === "reddit_read").length;
  $("account-note").textContent = s.accounts_available
    ? `${xCount} X · ${redditCount} Reddit accounts`
    : "Unavailable in this node build";
  $("codex-form")
    .querySelector("button[type=submit]")!
    .toggleAttribute("disabled", busy || !canConnectCodex(s));
  $("x-form")
    .querySelector("button[type=submit]")!
    .toggleAttribute("disabled", busy || !s.accounts_available);
  $("reddit-form")
    .querySelector("button[type=submit]")!
    .toggleAttribute("disabled", busy || !s.accounts_available);
  $("cancel-login").hidden = !s.login_pending;
  $("codex-note").textContent = codexNote(s);
}
async function refresh(afterMutation = false) {
  // Model connection controls are hidden in the X-only desktop UI.
  if (!$("local-api-panel").closest<HTMLElement>("section")!.hidden) void refreshClaude();
  void refreshDiagnostics();
  void refreshUpdate();
  if (polling) {
    if (!afterMutation) return;
    await polling;
  }
  const epoch = mutationEpoch;
  const request = (async () => {
    try {
      const status = await api.status();
      // A poll begun before a mutation must not restore the old registry rows.
      if (epoch === mutationEpoch) render(status);
      // The first full render tells the updater this version's window works.
      if (!acknowledged) {
        acknowledged = true;
        void api.updateAck().catch(() => undefined);
      }
    } catch (e) {
      if (epoch === mutationEpoch) notice(errorMessage(e), true);
    }
  })();
  polling = request;
  try { await request; }
  finally { if (polling === request) polling = undefined; }
}
// Claude status verifies the bundled runtime and launches its CLI. Poll it on
// its own so that cost never delays node status, such as a paired identity.
// Its result re-renders through render(), which swaps account rows only when
// they changed, so it never drops focus between the two polls either.
async function refreshClaude() {
  if (claudePolling) return;
  claudePolling = true;
  try {
    claudeStatus = await api.claudeStatus();
    if (snapshot) render(snapshot);
  } catch (e) {
    notice(errorMessage(e), true);
  } finally {
    claudePolling = false;
  }
}
// Diagnostics are optional and poll independently. A slow or older node must
// not delay account actions, node status, or replace their feedback.
async function refreshDiagnostics() {
  if (diagnosticsPolling) return;
  diagnosticsPolling = true;
  let history: Diagnostics;
  try { history = await api.diagnostics(); }
  catch { history = { available: false }; }
  finally { diagnosticsPolling = false; }
  // Count web pages from the whole history: model attempts share its limit.
  setMetric("metric-web-served", webPagesServed(history));
  diagnostics = xDiagnostics(history);
  setText($("diagnostics-note"), diagnosticsNote(diagnostics));
  renderDiagnostics($("diagnostics-history"), diagnostics);
}
async function act(fn: () => Promise<void>, success: string) {
  if (busy) return;
  busy = true;
  mutationEpoch++;
  if (snapshot) render(snapshot);
  notice("Working…");
  try {
    await fn();
    notice(success);
  } catch (e) {
    notice(errorMessage(e), true);
  } finally {
    busy = false;
    await refresh(true);
  }
}
// "Later" hides an available update (for 24 hours, saved natively). A
// required update cannot be dismissed: the node gets no new jobs until it is
// installed. All update text is inserted with textContent.
let dismissedUpdate = "";
let toastVersion: string | undefined;
function renderUpdate(s: Snapshot) {
  const toast = updateToast(updateStatus, s, dismissedUpdate);
  const element = $("update-toast");
  element.hidden = !toast;
  if (toast) {
    toastVersion = toast.version;
    setText($("update-text"), toast.title);
    setText($("update-detail"), toast.detail);
    $("update-detail").hidden = !toast.detail;
    const list = document.createElement("ul");
    for (const highlight of toast.highlights) {
      const item = document.createElement("li");
      item.textContent = highlight;
      list.append(item);
    }
    if (list.innerHTML !== $("update-highlights").innerHTML) $("update-highlights").replaceChildren(...list.childNodes);
    const actions = toast.buttons.map((b) => `${b.action}:${b.label}`).join("|");
    if ($("update-actions").dataset.actions !== actions) {
      $("update-actions").dataset.actions = actions;
      $("update-actions").replaceChildren(...toast.buttons.map((b, i) => {
        const button = document.createElement("button");
        button.type = "button";
        button.textContent = b.label;
        if (i > 0) button.className = "quiet";
        button.addEventListener("click", () => updateAction(b.action));
        return button;
      }));
    }
    element.className = toast.level === "required" ? "update-toast danger" : "update-toast";
    element.setAttribute("role", toast.level === "required" ? "alert" : "status");
  }
  const banner = updatedBanner(updateStatus);
  $("updated-banner").hidden = !banner;
  if (banner) {
    setText($("updated-title"), banner.title);
    const list = document.createElement("ul");
    for (const highlight of banner.highlights) {
      const item = document.createElement("li");
      item.textContent = highlight;
      list.append(item);
    }
    if (list.innerHTML !== $("updated-highlights").innerHTML) $("updated-highlights").replaceChildren(...list.childNodes);
    $("updated-automatic").hidden = !banner.offerAutomatic;
  }
  const failure = failureNotice(updateStatus);
  $("update-failure").hidden = !failure;
  if (failure) {
    setText($("failure-title"), failure.title);
    setText($("failure-detail"), failure.detail);
    $("failure-retry").hidden = !failure.retry;
  }
  setText($("update-summary"), updateSummary(updateStatus, s));
  for (const id of ["update-mode-notify", "update-mode-automatic"]) {
    const input = $<HTMLInputElement>(id);
    input.disabled = busy || !updateStatus;
    if (updateStatus) input.checked = input.value === updateStatus.mode;
  }
  $("update-check").toggleAttribute("disabled", busy || !updateStatus || ["downloading", "verifying", "draining", "installing"].includes(updateStatus.phase));
}
function updateAction(action: UpdateAction) {
  const version = toastVersion;
  switch (action) {
    case "install":
      void act(() => api.updateInstall(), "Downloading and checking the update. Accepted jobs finish before it installs");
      break;
    case "retry":
      void act(() => api.updateInstall(), "Trying the update again");
      break;
    case "download":
      void act(() => api.open("update"), "Opened the download page in your browser");
      break;
    case "notes":
      void act(() => api.open("changelog", validVersion(version) ? version : undefined), "Opened the changelog in your browser");
      break;
    case "cancel":
      void act(() => api.updateCancel(), "Update cancelled");
      break;
    case "later":
      dismissedUpdate = version ?? "";
      $("update-toast").hidden = true;
      // With the native updater, its saved snooze decides when to remind
      // again (24 hours), so the session-only dismissal is dropped once that
      // is saved; it remains only if saving failed.
      if (updateStatus)
        void api.updateLater().then(() => {
          if (updateStatus?.phase === "available" && updateStatus.latest === version) updateStatus = { ...updateStatus, snoozed: true };
          if (dismissedUpdate === (version ?? "")) dismissedUpdate = "";
        }).catch(() => undefined).finally(() => void refreshUpdate());
      break;
  }
}
// Update status polls on its own, like diagnostics, and also arrives as an
// event whenever it changes.
async function refreshUpdate() {
  if (updatePolling) return;
  updatePolling = true;
  try { updateStatus = await api.updateStatus(); }
  catch { /* an older shell without the updater keeps the download link */ }
  finally { updatePolling = false; }
  if (snapshot) render(snapshot);
}
$("updated-notes").addEventListener("click", () => {
  const version = updateStatus?.updated?.version;
  void act(() => api.open("changelog", validVersion(version) ? version : undefined), "Opened the changelog in your browser");
});
$("updated-automatic").addEventListener("click", () => {
  void act(async () => {
    await api.setUpdateMode("automatic");
    await api.updateDismiss("updated");
  }, "Automatic updates are on. Scarlett installs new versions when accepted jobs finish");
});
$("updated-dismiss").addEventListener("click", () => {
  $("updated-banner").hidden = true;
  void api.updateDismiss("updated").catch(() => undefined).finally(() => void refreshUpdate());
});
$("failure-retry").addEventListener("click", () => {
  void act(async () => {
    await api.updateDismiss("failure");
    await api.updateInstall();
  }, "Trying the update again. Accepted jobs finish before it installs");
});
$("failure-download").addEventListener("click", () => {
  void act(() => api.open("update"), "Opened the download page in your browser");
});
$("failure-dismiss").addEventListener("click", () => {
  $("update-failure").hidden = true;
  void api.updateDismiss("failure").catch(() => undefined).finally(() => void refreshUpdate());
});
$("update-check").addEventListener("click", () => {
  void act(() => api.updateCheck(), "Checking for updates");
});
$("update-changelog").addEventListener("click", () => {
  void act(() => api.open("changelog"), "Opened the changelog in your browser");
});
for (const id of ["update-mode-notify", "update-mode-automatic"])
  $(id).addEventListener("change", () => {
    const mode = $<HTMLInputElement>(id).value as "notify" | "automatic";
    void act(() => api.setUpdateMode(mode), mode === "automatic"
      ? "Automatic updates are on. Scarlett installs new versions when accepted jobs finish"
      : "Scarlett will tell you when an update is available");
  });
for (const id of ["setup", "dashboard", "settings"] as const)
  $(id).addEventListener("click", () => {
    void act(() => api.open(id), "Opened in your browser");
  });
for (const action of ["start", "pause", "resume", "stop"] as const)
  $(action).addEventListener("click", () => {
    void act(
      () => api.control(action),
      action === "stop"
        ? "Node stopped"
        : action === "pause"
          ? "Paused. Accepted work can finish"
          : action === "resume"
            ? "New work resumed"
            : "Node starting",
    );
  });
$("pair-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const input = $<HTMLInputElement>("pair-code");
  const code = input.value;
  input.value = "";
  void act(() => api.pair(code), "Node paired");
});
$("codex-form").addEventListener("submit", (event) => {
  event.preventDefault();
  void act(
    () => api.connectCodex(),
    "Finish Codex login in your browser",
  );
});
$("cancel-login").addEventListener("click", () => {
  void act(() => api.cancelLogin(), "Login cancelled");
});
$("x-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const id = $<HTMLInputElement>("x-id").value;
  const token = $<HTMLInputElement>("x-token");
  const csrf = $<HTMLInputElement>("x-ct0");
  const auth = token.value;
  const ct0 = csrf.value;
  token.value = "";
  csrf.value = "";
  if (reimport) {
    const target = reimport.id;
    void act(async () => {
      await api.reconnectX(target, auth, ct0);
      finishReimport(target);
    }, REIMPORTED);
    return;
  }
  const aged = $<HTMLInputElement>("x-aged").checked;
  void act(
    async () => {
      await api.connectX(
        id,
        Number($<HTMLInputElement>("x-capacity").value),
        auth,
        ct0,
        aged,
      );
      $<HTMLInputElement>("x-aged").checked = false;
    },
    "X account connected locally",
  );
});
$("reddit-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const id = $<HTMLInputElement>("reddit-id").value.trim();
  const input = $<HTMLTextAreaElement>("reddit-session");
  const session = input.value;
  input.value = "";
  if (redditReconnect) {
    const target = redditReconnect.id;
    void act(async () => {
      await api.reconnectReddit(target, session);
      reimported.set(`reddit_read:${target}`, Date.now());
      endRedditReconnect();
    }, REDDIT_RECONNECTED);
    return;
  }
  void act(
    () => api.connectReddit(id, Number($<HTMLInputElement>("reddit-capacity").value), session),
    "Reddit account verified and saved on this device",
  );
});
for (const action of ["connect", "cancel", "disconnect"] as const) {
  $("claude-" + action).addEventListener("click", () => {
    void act(() => api.claude(action), action === "connect" ? "Finish Claude login in your browser" : action === "cancel" ? "Claude login cancelled" : "Claude disconnected locally");
  });
}
$("claude-mode").addEventListener("change", () => {
  $<HTMLInputElement>("claude-key").value = "";
  $("claude-key-label").hidden = $<HTMLSelectElement>("claude-mode").value !== "api_key";
});
$("api-start").addEventListener("click", () => {
  const key = $<HTMLInputElement>("claude-key");
  const value = key.value;
  key.value = "";
  const port = Number($<HTMLInputElement>("api-port").value);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) { notice("Choose a local port between 1024 and 65535", true); return; }
  const mode = $<HTMLSelectElement>("claude-mode").value as "subscription" | "api_key";
  if (mode === "api_key" && !value) { notice("Enter your Anthropic API key for API usage billing", true); return; }
  void act(() => api.localApi("start", port, mode === "api_key" ? value : "", mode), "Local API ready");
});
$("api-stop").addEventListener("click", () => { void act(() => api.localApi("stop"), "Local API stopped"); });
$("api-show-key").addEventListener("click", () => {
  void act(async () => {
    $<HTMLInputElement>("api-key").value = await api.localKey();
    $<HTMLInputElement>("api-key").type = "text";
    $("api-key-label").hidden = false;
    $("api-hide-key").hidden = false;
  }, "Keep this key private");
});
function hideLocalKey() {
  $<HTMLInputElement>("api-key").value = "";
  $<HTMLInputElement>("api-key").type = "password";
  $("api-key-label").hidden = true;
  $("api-hide-key").hidden = true;
}
$("api-hide-key").addEventListener("click", hideLocalKey);
window.addEventListener("blur", hideLocalKey);
window.addEventListener("pagehide", () => {
  hideLocalKey();
  for (const id of ["pair-code", "x-token", "x-ct0", "reddit-session", "reddit-login-password", "reddit-login-code", "reddit-batch-password", "reddit-batch-code", "claude-key"])
    $<HTMLInputElement>(id).value = "";
});
async function loadPreferences() {
  const settings = await api.preferences();
  savedPreferences = settings;
  $<HTMLInputElement>("api-port").value = String(settings.local_api_port);
  $<HTMLInputElement>("saved-api-port").value = String(settings.local_api_port);
  $<HTMLInputElement>("background").checked = settings.background;
  $<HTMLInputElement>("x-concurrency").value = String(settings.x_concurrency);
  $<HTMLSelectElement>("web-concurrency").value = String(settings.web_concurrency);
  $<HTMLSelectElement>("web-browser-concurrency").value = String(settings.web_browser_concurrency);
  $<HTMLInputElement>("serve-web").checked = settings.serve_web;
  preferencesAvailable = true;
  try {
    $<HTMLInputElement>("autostart").checked = await api.autostart();
    autostartAvailable = true;
    $("autostart").removeAttribute("disabled");
  } catch (e) { notice(errorMessage(e), true); }
}
$("preferences-form").addEventListener("submit", event => {
  event.preventDefault();
  const port = Number($<HTMLInputElement>("saved-api-port").value);
  const background = $<HTMLInputElement>("background").checked;
  const xConcurrency = Number($<HTMLInputElement>("x-concurrency").value);
  const webConcurrency = Number($<HTMLSelectElement>("web-concurrency").value);
  const webBrowserConcurrency = Number($<HTMLSelectElement>("web-browser-concurrency").value);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) { notice("Choose a local port between 1024 and 65535", true); return; }
  if (!Number.isInteger(xConcurrency) || xConcurrency < 1 || xConcurrency > MAX_X_CONCURRENCY) { notice(`Choose an X and Reddit job limit between 1 and ${MAX_X_CONCURRENCY}`, true); return; }
  if (!validWebConcurrency(webConcurrency)) { notice("Choose how many web pages to load at once", true); return; }
  if (!validWebBrowserConcurrency(webBrowserConcurrency)) { notice("Choose how many browser pages to load at once", true); return; }
  void act(async () => {
    const current = await api.preferences().catch(() => savedPreferences);
    await api.savePreferences({schema: 1, local_api_port: port, background, x_concurrency: xConcurrency,
      updates: current?.updates ?? "notify", resume_serving: current?.resume_serving ?? false,
      serve_web: current?.serve_web ?? true, web_concurrency: webConcurrency, web_browser_concurrency: webBrowserConcurrency});
    if (!snapshot?.local_api?.running) $<HTMLInputElement>("api-port").value = String(port);
  }, background
    ? "Preferences saved. Closing the window keeps Scarlett running"
    : "Preferences saved. Closing the window quits Scarlett");
});
$("serve-web").addEventListener("change", () => {
  const input = $<HTMLInputElement>("serve-web");
  const enabled = input.checked;
  if (busy) { input.checked = !enabled; return; }
  void act(async () => {
    try { await api.setWebServing(enabled); }
    finally {
      // Show what is saved, whether or not the change was.
      const saved = await api.preferences().catch(() => undefined);
      if (saved) { savedPreferences = saved; input.checked = saved.serve_web; }
    }
  }, webServingSaved(enabled, !!snapshot?.supervised));
});
$("autostart").addEventListener("change", () => {
  const input = $<HTMLInputElement>("autostart");
  void act(async () => {
    try { await api.setAutostart(input.checked); }
    finally {
      try { input.checked = await api.autostart(); }
      catch (e) { autostartAvailable = false; input.disabled = true; throw e; }
    }
  }, "Login setting updated");
});
void loadPreferences().catch(e => notice(errorMessage(e), true));
void refresh();
setInterval(() => {
  if (!busy) void refresh();
}, 3000);

void listen<UpdateStatus>("update-status", (event) => {
  updateStatus = event.payload;
  if (snapshot) render(snapshot);
});
void listen<string>("autostart-error", (event) =>
  notice("Scarlett could not start the node again. " + errorMessage(event.payload), true),
);
// A scheduled automatic install counts down each second.
setInterval(() => {
  if (snapshot && updateStatus?.phase === "scheduled") renderUpdate(snapshot);
}, 1000);
void listen<string>("shutdown-error", (event) =>
  notice(
    "Scarlett could not stop safely. " + errorMessage(event.payload),
    true,
  ),
);

async function loadBrowserProfiles() {
  const select = $<HTMLSelectElement>("x-profile");
  try {
    const profiles = await api.browserProfiles();
    select.replaceChildren();
    const choose = document.createElement("option");
    choose.value = "";
    choose.textContent = profiles.length ? "Choose a browser profile" : "No profiles found, use cookie paste";
    select.append(choose);
    for (const profile of profiles) {
      const option = document.createElement("option");
      option.value = profile.id;
      option.textContent = profile.label;
      select.append(option);
    }
    browserProfilesAvailable = profiles.length > 0;
    $("x-import-note").textContent = profiles.length ? "Imported accounts are configured locally; X verifies access when work runs" : "Sign in to X in a standard browser profile, or paste the two session cookies";
  } catch {
    select.replaceChildren();
    const option = document.createElement("option");
    option.value = "";
    option.textContent = "Browser import unavailable, use cookie paste";
    select.append(option);
  }
  if (snapshot) render(snapshot);
}
$("x-profile").addEventListener("change", () => {
  $<HTMLInputElement>("x-consent").checked = false;
  if (snapshot) render(snapshot);
});
$("x-consent").addEventListener("change", () => { if (snapshot) render(snapshot); });
$("x-import").addEventListener("click", () => {
  const profile = $<HTMLSelectElement>("x-profile").value;
  const consent = $<HTMLInputElement>("x-consent").checked;
  if (!profile || !consent) { notice("Choose a profile and allow importing its X session", true); return; }
  if (reimport) {
    const target = reimport.id;
    void act(async () => {
      await api.reimportX(profile, target, consent);
      for (const id of ["x-token", "x-ct0"]) $<HTMLInputElement>(id).value = "";
      $<HTMLInputElement>("x-consent").checked = false;
      finishReimport(target);
    }, REIMPORTED);
    return;
  }
  const aged = $<HTMLInputElement>("x-aged").checked;
  void act(async () => {
    await api.importX(profile, $<HTMLInputElement>("x-id").value.trim(), Number($<HTMLInputElement>("x-capacity").value), consent, aged);
    for (const id of ["x-token", "x-ct0"]) $<HTMLInputElement>(id).value = "";
    $<HTMLInputElement>("x-consent").checked = false;
    $<HTMLInputElement>("x-aged").checked = false;
  }, "X account imported on this device");
});
void loadBrowserProfiles();

// Re-import reuses the X form above for the same local account ID: the ID and
// job limit stay fixed and only the saved session is replaced.
function startReimport(a: Account) {
  const id = $<HTMLInputElement>("x-id");
  const capacity = $<HTMLInputElement>("x-capacity");
  if (!reimport)
    reimport = { id: a.id, id_before: id.value, capacity_before: capacity.value };
  else reimport.id = a.id;
  id.value = a.id;
  id.readOnly = true;
  capacity.value = String(a.concurrency);
  capacity.disabled = true;
  for (const input of [id, capacity]) input.classList.add("locked");
  $<HTMLInputElement>("x-consent").checked = false;
  $<HTMLInputElement>("x-aged").checked = false;
  $("x-aged-row").hidden = true;
  $("x-reimport-title").textContent = `Re-import X · ${a.id}`;
  $("x-reimport").hidden = false;
  for (const field of ["x-profile", "x-token"])
    $(field).setAttribute("aria-describedby", "x-reimport-title");
  revealControl($("x-form"));
  $("x-form").scrollIntoView({ block: "start" });
  const profile = $<HTMLSelectElement>("x-profile");
  (profile.disabled ? $("x-token") : profile).focus();
  if (snapshot) render(snapshot);
}
function endReimport() {
  if (!reimport) return;
  const id = $<HTMLInputElement>("x-id");
  const capacity = $<HTMLInputElement>("x-capacity");
  id.readOnly = false;
  id.value = reimport.id_before;
  capacity.disabled = false;
  for (const input of [id, capacity]) input.classList.remove("locked");
  capacity.value = reimport.capacity_before;
  reimport = undefined;
  $("x-reimport").hidden = true;
  $<HTMLInputElement>("x-aged").checked = false;
  $("x-aged-row").hidden = false;
  for (const field of ["x-profile", "x-token"]) $(field).removeAttribute("aria-describedby");
}
function finishReimport(id: string) {
  reimported.set(`x_read:${id}`, Date.now());
  endReimport();
}
function startRedditReconnect(a: Account) {
  const id = $<HTMLInputElement>("reddit-id");
  if (!redditReconnect) redditReconnect = { id: a.id, id_before: id.value };
  else redditReconnect.id = a.id;
  id.value = a.id;
  id.readOnly = true;
  id.classList.add("locked");
  $("reddit-reconnect-title").textContent = `Reconnect Reddit · ${a.id}`;
  $("reddit-reconnect").hidden = false;
  revealControl($("reddit-form"));
  $("reddit-form").scrollIntoView({ block: "start" });
  $<HTMLTextAreaElement>("reddit-session").focus();
  if (snapshot) render(snapshot);
}
function endRedditReconnect() {
  if (!redditReconnect) return;
  const id = $<HTMLInputElement>("reddit-id");
  id.readOnly = false;
  id.value = redditReconnect.id_before;
  id.classList.remove("locked");
  redditReconnect = undefined;
  $("reddit-reconnect").hidden = true;
}
$("reddit-reconnect-cancel").addEventListener("click", () => {
  const id = redditReconnect?.id;
  endRedditReconnect();
  if (snapshot) render(snapshot);
  const origin = $("accounts").querySelector<HTMLButtonElement>(`button[aria-describedby="account-reddit_read-${id}"]`);
  (origin ?? $("reddit-id")).focus();
});
$("x-reimport-cancel").addEventListener("click", () => {
  const id = reimport?.id;
  endReimport();
  if (snapshot) render(snapshot);
  // Return focus to the row button that started the re-import.
  const origin = $("accounts").querySelector<HTMLButtonElement>(
    `button[aria-describedby="account-x_read-${id}"]`,
  );
  (origin ?? $("x-id")).focus();
});

let xLoginPending: XLoginStatus | null = null;
let xLoginBusy = false;
let xLoginVersion = 0;
let xLoginCancelling = false;
let cancelXLoginExpiry = () => {};
function renderXLogin(result?: XLoginStatus) {
 if (result) {
  xLoginPending = result.status === "pending" ? result : null;
  $("x-login-note").textContent = xLoginMessage(result);
 }
 cancelXLoginExpiry();
 const operation = xLoginPending;
 const version = xLoginVersion;
 if (operation?.expires_at) {
  cancelXLoginExpiry = scheduleXLoginExpiry(operation.expires_at,
   () => { void discardXLogin({status: "error", code: "restart_login"}); },
   () => version === xLoginVersion && xLoginPending === operation);
 }
 const pending = !!xLoginPending;
 $("x-challenge-form").hidden = !pending;
 if (result?.status === "pending") {
  revealControl($("x-challenge-form"));
  $("x-login-code").focus();
 }
 $("x-login-cancel").hidden = !pending && !xLoginBusy;
 $("x-login-start").toggleAttribute("disabled", xLoginBusy || xLoginCancelling || pending);
 $("x-login-continue").toggleAttribute("disabled", xLoginBusy || xLoginCancelling);
 $("x-login-cancel").toggleAttribute("disabled", xLoginCancelling);
 for (const id of ["x-login-id", "x-login-capacity", "x-login-reconnect", "x-login-username", "x-login-password"]) $(id).toggleAttribute("disabled", pending || xLoginBusy || xLoginCancelling);
}
async function runXLogin(action: () => Promise<XLoginStatus>) {
 if (xLoginBusy || xLoginCancelling) return;
 xLoginBusy = true;
 const version = ++xLoginVersion;
 $("x-login-note").textContent = "Waiting for the browser login";
 renderXLogin();
 try { const result = await action(); if (version === xLoginVersion) renderXLogin(result); } catch (error) { if (version === xLoginVersion) { xLoginPending = null; $("x-login-note").textContent = errorMessage(error); } }
 finally { if (version === xLoginVersion) { xLoginBusy = false; renderXLogin(); await refresh(); } }
}
$("x-login-form").addEventListener("submit", (event) => {
 event.preventDefault();
 const password = $<HTMLInputElement>("x-login-password").value;
 $<HTMLInputElement>("x-login-password").value = "";
 const id = $<HTMLInputElement>("x-login-id").value;
 const concurrency = Number($<HTMLInputElement>("x-login-capacity").value);
 const reconnect = $<HTMLInputElement>("x-login-reconnect").checked;
 const username = $<HTMLInputElement>("x-login-username").value;
 void runXLogin(() => api.startXLogin(id, concurrency, reconnect, username, password));
});
$("x-challenge-form").addEventListener("submit", (event) => {
 event.preventDefault();
 const code = $<HTMLInputElement>("x-login-code").value;
 $<HTMLInputElement>("x-login-code").value = "";
 const pending = xLoginPending;
 if (!pending?.id || !pending.challenge_id) return;
 void runXLogin(() => api.continueXLogin(pending.id!, pending.challenge_id!, code));
});
async function discardXLogin(result: XLoginStatus) {
 ++xLoginVersion;
 cancelXLoginExpiry();
 xLoginPending = null;
 xLoginCancelling = true;
 xLoginBusy = false;
 $<HTMLInputElement>("x-login-password").value = "";
 $<HTMLInputElement>("x-login-code").value = "";
 renderXLogin(result);
 try { await api.cancelXLogin(); }
 catch (error) { notice(errorMessage(error), true); }
 finally { xLoginCancelling = false; renderXLogin(); }
}
$("x-login-cancel").addEventListener("click", () => {
 void discardXLogin({ status: "cancelled" });
});

let redditLoginPending: RedditLoginStatus | null = null;
let redditLoginBusy = false;
function renderRedditLogin(result?: RedditLoginStatus) {
  if (result) {
    redditLoginPending = result.status === "pending" ? result : null;
    $("reddit-login-note").textContent = redditLoginMessage(result);
  }
  const pending = Boolean(redditLoginPending?.challenge_id);
  $("reddit-challenge-form").hidden = !pending;
  $("reddit-login-cancel").hidden = !pending && !redditLoginBusy;
  $("reddit-login-start").toggleAttribute("disabled", redditLoginBusy || pending);
  $("reddit-login-continue").toggleAttribute("disabled", redditLoginBusy);
  for (const id of ["reddit-login-id", "reddit-login-reconnect", "reddit-login-username", "reddit-login-password"])
    $(id).toggleAttribute("disabled", pending || redditLoginBusy);
}
async function runRedditLogin(action: () => Promise<RedditLoginStatus>) {
  if (redditLoginBusy) return;
  redditLoginBusy = true;
  $("reddit-login-note").textContent = "Waiting for the Reddit browser sign-in";
  renderRedditLogin();
  try { renderRedditLogin(await action()); }
  catch (error) { redditLoginPending = null; $("reddit-login-note").textContent = errorMessage(error); }
  finally { redditLoginBusy = false; renderRedditLogin(); await refresh(); }
}
$("reddit-login-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const password = $<HTMLInputElement>("reddit-login-password").value;
  $<HTMLInputElement>("reddit-login-password").value = "";
  const id = $<HTMLInputElement>("reddit-login-id").value.trim();
  const reconnect = $<HTMLInputElement>("reddit-login-reconnect").checked;
  const username = $<HTMLInputElement>("reddit-login-username").value.trim();
  void runRedditLogin(() => api.startRedditLogin(id, reconnect, username, password));
});
$("reddit-challenge-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const code = $<HTMLInputElement>("reddit-login-code").value;
  $<HTMLInputElement>("reddit-login-code").value = "";
  const pending = redditLoginPending;
  if (!pending?.id || !pending.challenge_id) return;
  void runRedditLogin(() => api.continueRedditLogin(pending.id!, pending.challenge_id!, code));
});
$("reddit-login-cancel").addEventListener("click", () => {
  redditLoginPending = null;
  $<HTMLInputElement>("reddit-login-password").value = "";
  $<HTMLInputElement>("reddit-login-code").value = "";
  void api.cancelRedditLogin().then(() => renderRedditLogin({ status: "cancelled" })).catch((e) => notice(errorMessage(e), true));
});

let redditBatchState: RedditBatchResponse | null = null;
let redditBatchBusy = false;
let redditBatchCancelling = false;
let redditBatchVersion = 0;
function renderRedditBatch(state?: RedditBatchResponse) {
  if (state) redditBatchState = state;
  const s = redditBatchState;
  const list = $("reddit-batch-list");
  list.replaceChildren();
  if (s) {
    for (const a of s.accounts) {
      const li = document.createElement("li");
      const label = redditBatchStateLabel(a.state);
      li.textContent = a.username ? `${a.id} (@${a.username}): ${label}` : `${a.id}: ${label}`;
      list.appendChild(li);
    }
  }
  const current = s?.current_id ?? "";
  const currentAccount = s?.accounts.find((a) => a.id === current);
  const inChallenge = s?.status === "challenge" || currentAccount?.state === "challenge";
  $("reddit-batch-step-form").hidden = !current || inChallenge;
  $("reddit-batch-challenge-form").hidden = !current || !inChallenge;
  if (current) $("reddit-batch-current-title").textContent = `Current Reddit account: ${current}`;
  if (s?.status === "completed") $("reddit-batch-note").textContent = "All selected Reddit accounts connected";
  else if (s?.status === "challenge") $("reddit-batch-note").textContent = `Complete the challenge for ${current} in the browser window, then continue`;
  else if (s?.status === "cancelled") $("reddit-batch-note").textContent = "Reddit login batch cancelled. Resume when ready";
  else if (s?.status === "error") $("reddit-batch-note").textContent = errorMessage(s.code ?? "login_failed");
  else if (s?.code) $("reddit-batch-note").textContent = s.code === "restart_login" ? `Sign in again to continue ${current}` : errorMessage(s.code);
  else if (current) $("reddit-batch-note").textContent = `Next account: ${current}`;
  else $("reddit-batch-note").textContent = "";
  for (const id of ["reddit-batch-start", "reddit-batch-resume", "reddit-batch-step-submit", "reddit-batch-continue"])
    $(id).toggleAttribute("disabled", redditBatchBusy || redditBatchCancelling);
  $("reddit-batch-cancel").toggleAttribute("disabled", redditBatchCancelling);
}
async function runRedditBatch(action: () => Promise<RedditBatchResponse>) {
  if (redditBatchBusy || redditBatchCancelling) return;
  redditBatchBusy = true;
  const version = ++redditBatchVersion;
  renderRedditBatch();
  try {
    const result = await action();
    if (version === redditBatchVersion) renderRedditBatch(result);
  } catch (error) {
    if (version === redditBatchVersion) $("reddit-batch-note").textContent = errorMessage(error);
  } finally {
    if (version === redditBatchVersion) {
      redditBatchBusy = false;
      renderRedditBatch();
      await refresh();
    }
  }
}
$("reddit-batch-select-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const ids = $<HTMLInputElement>("reddit-batch-ids").value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
  if (ids.length === 0 || ids.length > 100) { notice("Choose between 1 and 100 unique Reddit account IDs", true); return; }
  void runRedditBatch(() => api.redditBatchStart(ids));
});
$("reddit-batch-resume").addEventListener("click", () => {
  void runRedditBatch(() => api.redditBatchResume());
});
$("reddit-batch-cancel").addEventListener("click", () => {
  if (redditBatchCancelling) return;
  ++redditBatchVersion;
  redditBatchCancelling = true;
  redditBatchBusy = false;
  $<HTMLInputElement>("reddit-batch-password").value = "";
  $<HTMLInputElement>("reddit-batch-code").value = "";
  renderRedditBatch();
  void api.redditBatchCancel()
    .then((result) => renderRedditBatch(result))
    .catch((e) => notice(errorMessage(e), true))
    .finally(() => { redditBatchCancelling = false; renderRedditBatch(); void refresh(); });
});
$("reddit-batch-step-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const current = redditBatchState?.current_id;
  if (!current) return;
  const password = $<HTMLInputElement>("reddit-batch-password").value;
  $<HTMLInputElement>("reddit-batch-password").value = "";
  const username = $<HTMLInputElement>("reddit-batch-username").value.trim().replace(/^\/?u\//i, "").trim();
  if (!/^[A-Za-z0-9_-]{1,32}$/.test(username)) {
    notice("Enter a Reddit username (1-32 letters, digits, _ or -)", true);
    return;
  }
  void runRedditBatch(() => api.redditBatchStep(current, username, password));
});
$("reddit-batch-challenge-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const current = redditBatchState?.current_id;
  if (!current) return;
  const code = $<HTMLInputElement>("reddit-batch-code").value;
  $<HTMLInputElement>("reddit-batch-code").value = "";
  const challengeId = redditBatchState?.accounts.find((a) => a.id === current)?.challenge_id ?? "";
  void runRedditBatch(() => api.redditBatchContinue(current, challengeId, code));
});
