import { api } from "./api.ts";
import { $ } from "./connections.ts";
import { errorMessage } from "./model.ts";

const errors: Record<string, string> = {
  route_unavailable: "Choose a numbered Webshare route for Reddit before opening Chrome.",
  route_conflict: "Another account uses this Webshare session. Choose a different local ID.",
  account_changed: "The account or route changed. Check the local ID and reopen sign-in.",
  full: "You already have 32 Reddit accounts on this device.",
  duplicate_account: "This Reddit account is already connected. Select it in All accounts to reconnect.",
  identity_mismatch: "This is a different Reddit account. Your saved session hasn’t changed.",
  verification_failed: "Reddit couldn’t verify this session. Check the route and try signing in again.",
  restart_login: "The browser closed or sign-in expired. Start again to open a new window.",
  runtime_unavailable:
    "Couldn’t open Reddit in Chrome. Check that Chrome is installed and the assigned Webshare route works.",
  login_busy: "Finish or cancel the other sign-in first.",
  invalid_input: "Check the local ID and try again.",
};

export function setupRedditLogin(options: {
  blocked: () => boolean;
  reconnect: () => string | undefined;
  saved: (id: string) => Promise<void>;
}) {
  const field = $<HTMLInputElement>("reddit-id");
  const button = (name: string) => $<HTMLButtonElement>("reddit-window-" + name);
  const start = button("start"),
    finish = button("finish"),
    cancel = button("cancel");
  const note = $("reddit-window-note");
  let generation = 0;
  let expiry: number | undefined;
  let account = "";

  function render(state: "idle" | "opening" | "pending" | "checking" | "closing", message: string) {
    const active = state !== "idle";
    note.textContent = message;
    start.hidden = active;
    finish.hidden = state !== "pending" && state !== "checking";
    finish.disabled = state !== "pending";
    cancel.hidden = !active;
    cancel.disabled = state === "closing" || state === "checking";
    field.disabled = active;
    $("reddit-paste").hidden = active;
    $("reddit-reconnect-cancel").hidden = active;
    for (const id of ["x-login-panel", "x-import-panel"]) $(id).inert = active;
    if (!active) {
      window.clearTimeout(expiry);
      account = "";
    }
  }

  async function discard(expired = false) {
    if (!account || cancel.disabled) return;
    generation++;
    render("closing", "Closing Chrome");
    let message = expired ? errors.restart_login : "Sign-in cancelled";
    try {
      // Both providers share one app-owned browser operation.
      await api.cancelXLogin();
    } catch (error) {
      message = errorMessage(error);
    }
    render("idle", message);
    start.focus();
  }

  async function submit(open: boolean) {
    if (options.blocked()) return;
    const reconnect = options.reconnect();
    if (open) {
      if (account || !field.reportValidity()) return;
      account = reconnect ?? field.value.trim();
      expiry = window.setTimeout(() => void discard(true), 300000);
      render("opening", "Opening Reddit through your assigned Webshare session");
    } else {
      if (!account || finish.disabled) return;
      render("checking", "Verifying your Reddit account through Webshare");
    }
    const id = account;
    const version = ++generation;
    try {
      const { result } = await api.connections(
        open ? { action: "reddit_start", id, reconnect: !!reconnect } : { action: "reddit_finish", id },
      );
      if (version !== generation) return;
      if (result === "pending") {
        render(
          "pending",
          open
            ? "Complete sign-in and any checks in Chrome. Leave the window open and choose Finish sign-in here within five minutes."
            : "Reddit hasn’t finished signing you in. Complete the checks in Chrome, then choose Finish sign-in again.",
        );
        finish.focus();
      } else if (result === "updated") {
        render("idle", "");
        await options.saved(id);
      } else {
        render("idle", errors[result] ?? "Couldn’t finish sign-in. Check this account and try again.");
      }
    } catch (error) {
      if (version === generation) render("idle", errorMessage(error));
    }
  }
  start.onclick = () => void submit(true);
  finish.onclick = () => void submit(false);
  cancel.onclick = () => void discard();
  field.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      start.click();
    }
  });
  return { active: () => !!account };
}
