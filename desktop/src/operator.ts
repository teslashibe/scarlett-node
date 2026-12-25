import { $, escape, setupConnections } from "./connections.ts";
import { icon, logo } from "./icons.ts";
import {
  accountLimit,
  accountRow,
  keyOf,
  provider,
  routeDescription,
  routeSource,
  routeText,
  suggest,
} from "./connection-model.ts";
import {
  accountHealth,
  externalRuntime,
  lastHeartbeat,
  readHealth,
  type Account,
  type Snapshot,
} from "./model.ts";

type Row = ReturnType<typeof accountRow>;
type Controls = {
  remove: (account: Account) => void;
  reconnect: (account: Account) => void;
  clear: () => void;
  loginActive: () => boolean;
  refresh: () => Promise<void>;
};
const input = (id: string) => $<HTMLInputElement>(id);
const status = (row: Row) => {
  const tone =
    row.needsLogin || row.status === "Unavailable"
      ? "red"
      : row.status === "Ready"
        ? "green"
        : row.status === "In use"
          ? "blue"
          : row.warm || row.status === "Resting"
            ? "gold"
            : "muted";
  return `<span class="line status"><i class="dot ${tone}"></i>${row.status}</span>`;
};
function read(row: Row) {
  if (!row.latest) return "—";
  const seconds = Math.max(0, Math.floor(Date.now() / 1000 - row.latest.at));
  const ago =
    seconds < 60
      ? "Just now"
      : seconds < 3600
        ? Math.floor(seconds / 60) + "m ago"
        : seconds < 86400
          ? Math.floor(seconds / 3600) + "h ago"
          : Math.floor(seconds / 86400) + "d ago";
  if (row.failed) {
    const issue = row.latest.gate
      ? "Blocked"
      : !row.latest.http
        ? "No reply"
        : row.latest.http >= 400
          ? "HTTP " + row.latest.http
          : "Failed";
    return `<span class="line read gold" title="${ago}">${icon("alert", 13)}${issue}</span>`;
  }
  if (row.issues)
    return `<span class="line read" title="Latest read succeeded · Another operation failed">${icon("alert", 13, "gold")}${ago}</span>`;
  return `<span class="line read">${icon("check", 14, "green")}${ago}</span>`;
}
const rowId = (a: Account) => "account-" + a.service + "-" + a.id;
const fields = (r: Row) => [r.label, r.a.id, r.status, r.latest?.at ?? 0, r.route?.number ?? 0];
// Preserve focus and scroll across polls even when just one read time changes.
const previous = new WeakMap<HTMLElement, string>();
function replace(id: string, html: string) {
  const el = $(id);
  if (previous.get(el) === html) return;
  const focus = el.contains(document.activeElement) ? document.activeElement?.id : undefined;
  el.innerHTML = html;
  previous.set(el, html);
  if (focus) document.getElementById(focus)?.focus({ preventScroll: true });
}

export function setupOperator(controls: Controls) {
  let page = "all",
    filter = "all",
    selection = "",
    sort = -1,
    direction = 1;
  let saved = "",
    busy = false,
    waiting: ReadonlyMap<string, number> = new Map();
  let s: Snapshot | undefined;
  const query = input("query"),
    dialog = $<HTMLDialogElement>("connect-dialog");
  const wide = matchMedia("(min-width:1150px)");
  let details = wide.matches;
  const routes = setupConnections(draw, controls.refresh, (r) => {
    visit(r.service);
    details = true;
    selection = keyOf(r);
    draw();
    document.getElementById("account-" + r.service + "-" + r.id)?.scrollIntoView({ block: "nearest" });
  });
  const social = () => s?.accounts.filter((a) => a.service !== "codex") ?? [];
  function usage() {
    if (!s) return;
    const live = ["running", "draining"].includes(s.observation?.state ?? "");
    const beat = lastHeartbeat(s);
    $("heartbeat").textContent = live ? "· " + beat.value : "";
    $("heartbeat").title = beat.note;
    $("jobs").textContent = live ? (s.observation?.in_flight ?? "—") + " active" : "";
    $("jobs").hidden = !live;
    $("web-state").textContent = s.web_restart_pending
      ? "Pending"
      : s.web_enabled === undefined
        ? ""
        : s.web_enabled
          ? "On"
          : "Off";
    const services = live ? s.observation?.services : undefined;
    replace(
      "capacity",
      ["reddit_read", "x_read", "web"]
        .map((service) => {
          const h = services?.find((a) => a.kind === service);
          const n = Math.min(h?.capacity ?? 0, 32);
          const used = h?.in_flight;
          return `<div class="mini"><div class="spread">${provider(service)}<span>${used ?? "—"} / ${h?.capacity ?? "—"}</span></div>
    ${n ? `<div class="ticks" aria-hidden="true">${Array.from({ length: n }, (_, i) => `<i class="${i < (used ?? 0) ? "used" : ""}"></i>`).join("")}</div>` : ""}</div>`;
        })
        .join(""),
    );
    const web = services?.find((a) => a.kind === "web");
    const browsers = web?.browser;
    const active = web?.in_flight ?? 0,
      inside = browsers?.in_flight ?? 0;
    replace(
      "web-usage",
      web?.capacity
        ? `<div class="meter" aria-hidden="true">${Array.from({ length: Math.min(32, web.capacity) }, (_, i) => `<i class="${i < inside ? "browser" : i < active ? "busy" : ""}"></i>`).join("")}</div>
    <div class="flex small muted"><i class="dot green"></i>${web.in_flight ?? "—"} / ${web.capacity} web jobs <i class="dot blue"></i>${browsers?.in_flight ?? "—"} / ${browsers?.capacity ?? "—"} in the hidden browser · ${web.egress === "proxy" ? "Proxy" : web.egress === "direct" ? "Direct" : "Unknown route"}</div>`
        : "",
    );
    $("web-preset").hidden =
      s.web_browser === false || !["webshare", "decodo"].includes(routes.route({ service: "web", id: "" })?.kind ?? "");
  }
  function draw() {
    if (!s) return;
    usage();
    const accounts = social();
    for (const service of ["all", "reddit_read", "x_read"])
      $(service + "-count").textContent = s.accounts_available
        ? String(accounts.filter((a) => service === "all" || service === a.service).length)
        : "—";
    if ($("account-view").hidden) return;
    const group = accounts
      .filter((a) => page === "all" || a.service === page)
      .map((a) => accountRow(s!, a, waiting.has(keyOf(a)), routes.route(a)));
    const search = query.value.toLowerCase().trim();
    const rows = group
      .filter((r) => filter === "all" || (filter === "warm" ? r.warm : r.attention))
      .filter((r) =>
        [
          r.a.id,
          r.label,
          provider(r.a.service),
          routeText(r.route),
          routeDescription(r.route),
          routeSource(r.route),
        ]
          .join(" ")
          .toLowerCase()
          .includes(search),
      );
    if (sort >= 0)
      rows.sort((a, b) => {
        const x = fields(a)[sort],
          y = fields(b)[sort];
        return (
          direction *
          (typeof x === "number" && typeof y === "number"
            ? x - y
            : String(x).localeCompare(String(y), undefined, { numeric: true }))
        );
      });
    for (const name of ["all", "warm", "attention"]) {
      const n = group.filter((a) => name === "all" || (name === "warm" ? a.warm : a.attention)).length;
      $("filter-" + name).textContent = String(n);
      $("filter-" + name).classList.toggle("red", name === "attention" && n > 0);
    }
    $("no-results").hidden = !!rows.length || !accounts.length;
    $("no-results").textContent = group.length
      ? "No matching accounts"
      : "No saved " + provider(page) + " accounts";
    $("account-note").textContent =
      rows.length +
      " of " +
      group.length +
      " accounts" +
      (page === "all" ? "" : " · " + (accountLimit(page) - group.length) + " spaces left");
    const selected = rows.find((r) => r.key === selection) ?? (wide.matches && details ? rows[0] : undefined);
    if (selected) selection = selected.key;
    replace(
      "accounts",
      rows
        .map(
          (r) => `<tr data-id="${escape(r.key)}" class="${details && selection === r.key ? "active" : ""}">
   <td><button class="handle" id="${escape(rowId(r.a))}" aria-expanded="${details && selection === r.key}" title="${escape(r.label)}">${logo(r.a.service[0])}<span>${escape(r.label)}</span></button></td>
   <td class="mono muted" title="${escape(r.a.id)}">${escape(r.a.id)}</td>
   <td>${status(r)}</td><td>${read(r)}</td>
   <td><span title="${routeDescription(r.route)} · ${routeSource(r.route)}" class="line route ${r.route?.conflict ? "gold" : ""}">${r.route?.conflict ? icon("alert", 14) : ""}${routeText(r.route)}</span></td><td>${icon("right", 14)}</td></tr>`,
        )
        .join(""),
    );
    $("details").hidden = !details || !selected;
    if (!selected || !details) return;
    const { a, route, needsLogin } = selected;
    const credential = selected.waiting ? "Checking new session" : accountHealth(s, a);
    const history = selected.waiting ? [] : readHealth(s, a);
    const locked = busy ? "disabled" : "";
    const reddit = a.service === "reddit_read";
    const searchFailures = selected.search404 ? group.filter((item) => item.search404).length : 0;
    const expanded = $("detail-more")?.hasAttribute("open") && $("detail-more").dataset.key === selected.key;
    const content = `<div class="panelhead spread">Account details<button class="iconbtn" id="detail-close" aria-label="Close details">${icon("close")}</button></div>
   <div class="block">
    <div class="identity flex">${logo(a.service[0], 29)}<div><h2>${escape(selected.label)}</h2><div class="muted">${provider(a.service)} · ${escape(a.id)}</div></div></div>
    ${status(selected)}
    <p class="gap">${escape(credential)}</p>
    <button id="detail-connect" class="btn ${needsLogin ? "primary" : ""}" ${locked}>${reddit ? "Reconnect Reddit" : "Sign in to X"}</button>
    ${reddit ? "" : `<button id="detail-import" class="btn" ${locked}>Import X session again</button>`}
   </div>
   <div class="block">
    <div class="spread"><h3>Connection</h3><button id="detail-route" class="link">View routes ${icon("arrow", 13)}</button></div>
    <div class="detailrow spread"><span>${routeSource(route)}</span><span class="mono">${routeText(route)}</span></div>
    ${route?.kind === "decodo" ? '<p class="muted">Decodo</p>' : route?.kind === "webshare" ? `<p class="muted">Webshare${route.uk ? " · United Kingdom" : ""}</p>` : ""}
    ${route?.conflict ? `<p class="gold">Shares a session with ${escape(route.conflict)}</p>` : ""}
   </div>
   <div class="block"><h3>Recent reads</h3>
    ${selected.issues ? `<p class="gold">${selected.issues} ${selected.issues === 1 ? "operation failed" : "operations failed"} on the last attempt</p>` : ""}
    ${searchFailures > 1 ? `<p class="gap">The last search returned HTTP 404 on ${searchFailures} X accounts. This response alone doesn’t tell us whether a login expired.</p>` : ""}
   ${history.map((item) => `<div class="health"><span class="${item.tone === "up" ? "green" : item.tone === "down" ? "red" : item.tone === "warn" ? "gold" : ""}">${escape(item.label)}</span><p>${escape(item.detail)}</p></div>`).join("") || '<p class="gap">No current read data</p>'}
   </div>
   <details id="detail-more" class="block" data-key="${escape(selected.key)}"><summary>More actions</summary><button id="detail-remove" ${locked} class="btn red">Remove account</button></details>`;
    replace("details", content);
    if (expanded) $<HTMLDetailsElement>("detail-more").open = true;
    $("detail-remove").onclick = () => controls.remove(a);
    $("detail-close").onclick = closeDetails;
    $("detail-route").onclick = () => {
      routes.select(selected.key);
      visit("routes");
    };
    $("detail-connect").onclick = () => openDialog(a, false);
    if (!reddit) $("detail-import").onclick = () => openDialog(a, true);
  }
  function closeDetails() {
    const target = social().find((a) => keyOf(a) === selection);
    details = false;
    draw();
    if (target) document.getElementById(rowId(target))?.focus({ preventScroll: true });
  }
  function filterBy(name: string) {
    filter = name;
    document.querySelectorAll<HTMLElement>("[data-filter]").forEach((el) => {
      el.classList.toggle("on", el.dataset.filter === name);
      el.setAttribute("aria-pressed", String(el.dataset.filter === name));
    });
    $("scrollList").scrollTop = 0;
    draw();
  }
  function visit(next: string) {
    page = next;
    $("rail").classList.remove("show");
    document.querySelectorAll<HTMLElement>(".nav").forEach((b) => {
      b.classList.toggle("current", b.dataset.page === next);
      if (b.dataset.page === next) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    });
    const view = ["all", "x_read", "reddit_read"].includes(next) ? "accounts" : next;
    document
      .querySelectorAll<HTMLElement>("[data-view]")
      .forEach((el) => (el.hidden = el.dataset.view !== view));
    if (view === "routes" || view === "web") void routes.refreshRoutes();
    if (view === "accounts") {
      $("accounts-heading").textContent = next === "all" ? "Accounts" : provider(next) + " accounts";
      selection = "";
      details = wide.matches;
      query.value = "";
      filterBy("all");
    }
  }
  function showHints() {
    for (const name of ["x", "x-login", "reddit"]) {
      const service = name === "reddit" ? "reddit_read" : "x_read";
      const field = input(name + "-id");
      const hint = $(name + "-hint");
      const id = field.value;
      const r = routes.route({ service, id });
      hint.classList.toggle("gold", !!r?.conflict);
      if (!id) hint.textContent = "Check the available IDs in Proxies";
      else if (!r) hint.textContent = "Check the assigned route in Proxies after connecting";
      else if (r.conflict) hint.textContent = routeDescription(r) + " · Shared with " + r.conflict;
      else if (service === "reddit_read") {
        hint.textContent = r.override
          ? "Current saved route · " + routeDescription(r)
          : "Reddit default · " + routeDescription(r);
      } else hint.textContent = "Route · " + routeDescription(r);
    }
  }
  for (const name of ["x", "x-login", "reddit"]) input(name + "-id").oninput = showHints;
  function openDialog(a?: Account, reimport = false) {
    if (busy || !s) return;
    const reddit = a?.service === "reddit_read";
    const login = !!a && !reddit && !reimport;
    $("connect-heading").textContent = a ? "Reconnect " + provider(a.service) + " · " + a.id : "Add account";
    const next = suggest("x_read", s.accounts, routes.all());
    input("x-login-id").value = login ? a.id : next;
    input("x-login-id").readOnly = login;
    input("x-login-reconnect").checked = login;
    input("x-login-reconnect").closest("label")!.hidden = login;
    input("x-login-username").value = login ? (a.username ?? "") : "";
    input("x-login-capacity").value = String(login ? a.concurrency : 1);
    input("x-id").value = next;
    input("reddit-id").value = suggest("reddit_read", s.accounts, routes.all());
    for (const id of ["x-login-panel", "x-import-panel", "reddit-panel"]) {
      const panel = $<HTMLDetailsElement>(id);
      panel.hidden = !!a && id !== (reddit ? "reddit-panel" : login ? "x-login-panel" : "x-import-panel");
      panel.open =
        (!!a && !panel.hidden) ||
        (!a &&
          ((page === "reddit_read" && id === "reddit-panel") ||
            (page === "x_read" && id === "x-login-panel")));
    }
    dialog.showModal();
    if (a && (reddit || reimport)) controls.reconnect(a);
    showHints();
  }
  function canClose() {
    if (controls.loginActive()) {
      const [panel, cancel] = !$("reddit-window-cancel").hidden
        ? ["reddit-panel", "reddit-window-cancel"]
        : !$("reddit-login-cancel").hidden
          ? ["reddit-login-panel", "reddit-login-cancel"]
          : !$("x-login-cancel").hidden
            ? ["x-login-panel", "x-login-cancel"]
            : ["reddit-batch-panel", "reddit-batch-cancel"];
      $<HTMLDetailsElement>(panel).open = true;
      $(cancel).focus();
      return false;
    }
    return !busy;
  }
  $("close-connect").onclick = () => {
    if (canClose()) dialog.close();
  };
  dialog.oncancel = (e) => {
    if (!canClose()) e.preventDefault();
  };
  dialog.onclose = () => {
    controls.clear();
    for (const id of [
      "x-token",
      "x-ct0",
      "x-login-password",
      "x-login-code",
      "reddit-session",
      "x-login-username",
      "reddit-login-username",
      "reddit-login-password",
      "reddit-login-code",
      "reddit-batch-username",
      "reddit-batch-password",
      "reddit-batch-code",
    ])
      input(id).value = "";
    for (const id of ["x-consent", "x-aged", "x-login-reconnect"]) input(id).checked = false;
    $("connect-feedback").hidden = true;
    $("x-login-note").textContent = "";
    $("reddit-window-note").textContent = "";
    $<HTMLDetailsElement>("reddit-paste").open = false;
  };
  $("add-account").onclick = () => openDialog();
  $("accounts").onclick = (e) => {
    const row = (e.target as HTMLElement).closest("tr");
    if (!row?.dataset.id) return;
    selection = row.dataset.id;
    details = true;
    draw();
    $("details").scrollTop = 0;
    if (!wide.matches) $("detail-close").focus();
  };
  document.querySelectorAll<HTMLElement>("[data-sort]").forEach(
    (b) =>
      (b.onclick = () => {
        const n = Number(b.dataset.sort);
        direction = sort === n ? -direction : n === 3 ? -1 : 1;
        sort = n;
        document.querySelectorAll("[aria-sort]").forEach((el) => el.removeAttribute("aria-sort"));
        b.parentElement!.setAttribute("aria-sort", direction < 0 ? "descending" : "ascending");
        draw();
      }),
  );
  document
    .querySelectorAll<HTMLElement>("[data-page]")
    .forEach((el) => (el.onclick = () => visit(el.dataset.page!)));
  document
    .querySelectorAll<HTMLElement>("[data-filter]")
    .forEach((el) => (el.onclick = () => filterBy(el.dataset.filter!)));
  $("menuToggle").onclick = () => $("rail").classList.toggle("show");
  $("main").addEventListener("click", () => $("rail").classList.remove("show"));
  query.oninput = () => {
    $("scrollList").scrollTop = 0;
    draw();
  };
  wide.onchange = () => {
    details = wide.matches;
    draw();
  };
  document.addEventListener("keydown", (e) => {
    if (document.querySelector("dialog[open]")) return;
    if (e.key === "Escape") {
      $("rail").classList.remove("show");
      if (!$("details").hidden) closeDetails();
    }
    if (
      e.key === "/" &&
      !$("account-view").hidden &&
      !e.metaKey &&
      !e.ctrlKey &&
      !(e.target as Element)?.closest("input,textarea,select")
    ) {
      e.preventDefault();
      query.focus();
    }
  });
  return {
    render(snapshot: Snapshot, locked: boolean, pending: ReadonlyMap<string, number>) {
      s = snapshot;
      busy = locked;
      waiting = pending;
      routes.running(s.supervised || externalRuntime(s));
      for (const id of ["add-account", "pick-import"])
        $(id).toggleAttribute("disabled", busy || !s.accounts_available);
      const registry = JSON.stringify(social().map(keyOf));
      if (saved !== registry) {
        saved = registry;
        void routes.refreshRoutes();
      }
      draw();
    },
    connected() {
      dialog.close();
      void routes.refreshRoutes();
    },
  };
}
