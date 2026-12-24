import { api } from "./api.ts";
import { errorMessage } from "./model.ts";
import { icon, logo } from "./icons.ts";
import {
  importLabel,
  provider,
  routeText,
  webshareEndpoint,
  routeDescription,
  keyOf,
  type Route,
  type Service,
  type Report,
} from "./connection-model.ts";

export const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
export const escape = (value: string) =>
  value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
const button = (id: string) => $<HTMLButtonElement>(id);
const popup = (id: string) => $<HTMLDialogElement>(id);
const problem: Record<string, string> = {
  invalid: "Check the proxy format and service.",
  conflict:
    "A saved account would share a Webshare session or has an unknown route. Choose a different block.",
  changed: "The settings changed. Preview again.",
  running: "Stop the node before saving a new route.",
};

export function setupConnections(
  changed: () => void,
  afterImport: () => Promise<void>,
  inspect: (r: Route) => void,
) {
  let routes: Route[] = [],
    selected = "",
    service: Service = "x_read",
    report: Report | undefined;
  let generation = 0,
    loading = false,
    running = false,
    stop = false,
    editing = false,
    staging = false,
    repairing = false;
  const dialog = popup("proxy-dialog"),
    endpoint = $<HTMLInputElement>("endpoint"),
    mode = $<HTMLSelectElement>("route-type");
  const region = $<HTMLSelectElement>("region");
  const files = popup("import-dialog");
  function showRoute() {
    const r =
      routes.find((a) => keyOf(a) === selected) ||
      routes.find((a) => a.id && a.conflict) ||
      routes.find((a) => a.saved) ||
      routes.find((a) => a.id);
    const box = $("route-current");
    box.hidden = !r;
    if (!r) return;
    selected = keyOf(r);
    const note =
      r.conflict === "web/pages"
        ? "Shares a session with web pages"
        : r.conflict
          ? `Shares a sticky session with ${r.conflict.split("/").at(-1)}`
          : r.override
            ? "The saved Reddit session takes priority"
            : r.saved
              ? "Assigned"
              : "Unused ID";
    box.classList.toggle("warn", !!r.conflict);
    box.innerHTML = `<div class="spread wrap"><span>${provider(r.service)} · <b>${escape(r.id)}</b> · ${routeDescription(r)} · ${escape(note)}</span>${r.saved ? '<button class="link" id="view-account">View account ↗</button>' : ""}</div>`;
    if (r.saved) $("view-account").onclick = () => inspect(r);
    document
      .querySelectorAll<HTMLElement>(".slot")
      .forEach((el) => el.setAttribute("aria-pressed", String(el.dataset.slot === selected)));
  }
  function board() {
    const sections = (["web", "reddit_read", "x_read"] as const).map((s) => {
      const base = routes.find((r) => r.service === s && !r.id);
      const rows = routes.filter((r) => r.service === s && r.id).sort((a, b) => a.id.localeCompare(b.id));
      const saved = rows.filter((r) => r.saved).length;
      return `<section class="group"><div class="spread"><div class="flex">${s === "web" ? icon("globe") : logo(s[0])}<h3>${provider(s)}</h3><span class="small muted">${s === "web" ? "" : saved + " / 32 · "}${routeDescription(base)}</span></div><button class="btn" data-edit="${s}">Configure</button></div>
   ${s === "web" ? '<p class="gap">Page requests and hidden browser traffic share this connection</p>' : `<div class="map">${rows.map((r) => `<button class="slot ${r.saved ? "used" : ""} ${r.override ? "over" : ""} ${r.conflict ? "clash" : ""}" data-slot="${escape(keyOf(r))}" title="${escape(r.id)} · ${routeDescription(r)}${r.conflict ? " · overlapping route" : ""}">${escape(r.id)}<span>${r.number || routeText(r)}</span></button>`).join("")}</div><p class="small">${rows.filter((r) => r.override).length} saved overrides · ${rows.filter((r) => r.saved && r.conflict).length} shared assignments · ${rows.filter((r) => !r.saved && !r.conflict && r.kind === "webshare" && r.number).length} free numbered routes</p>`}</section>`;
    });
    const shared = routes.filter((r) => r.service === "reddit_read" && r.saved && r.conflict);
    $("route-shared").hidden = shared.length === 0;
    $("route-shared-note").textContent =
      `${shared.length} Reddit ${shared.length === 1 ? "account has a shared route" : "accounts have shared routes"}`;
    $("route-boards").innerHTML = sections.join("");
    $("web-route").textContent = "Saved route · " + routeDescription(routes.find((r) => r.service === "web"));
    showRoute();
  }
  async function refreshRoutes() {
    const current = ++generation;
    $("route-status").textContent = "Reading local assignments…";
    try {
      const result = await api.connections({ action: "routes" });
      if (current !== generation) return;
      routes = result.routes;
      $("route-status").textContent =
        "Green cells are assigned. Blue marks a saved Reddit route. Amber marks a shared Webshare session.";
    } catch {
      if (current !== generation) return;
      routes = [];
      $("route-status").textContent =
        "Could not read the local routes. Check the private proxy files and refresh.";
    }
    board();
    changed();
  }
  $("reload-routes").onclick = () => void refreshRoutes();
  $("route-boards").onclick = (e) => {
    const b = (e.target as HTMLElement).closest("button");
    if (b?.dataset.slot) {
      selected = b.dataset.slot;
      showRoute();
    }
    if (b?.dataset.edit) configure(b.dataset.edit as Service);
  };
  $("edit-web").onclick = () => configure("web");
  function configure(s: Service) {
    service = s;
    region.value = "keep";
    $("proxy-title").textContent = provider(service) + " connection";
    $("proxy-help").textContent =
      service === "web"
        ? "Paste an HTTP proxy URL for Webshare (p.webshare.io) or Decodo (gate.decodo.com:7000). Include the username, password and port. Both receive the website name. Other proxies receive the checked IP address."
        : "Paste a Webshare HTTP or SOCKS5 endpoint with a numbered or rotating username. Use separate number ranges for X and Reddit. Rotating usernames start at 1 for each service. Saved Reddit routes take priority.";
    endpoint.value = "";
    mode.value = "proxy";
    invalidate();
    dialog.showModal();
  }
  function invalidate() {
    button("proxy-save").disabled = true;
    $("endpoint-label").hidden = endpoint.disabled = mode.value === "direct";
    $("region-label").hidden = endpoint.disabled || (service === "web" && !webshareEndpoint(endpoint.value));
    if ($("region-label").hidden) region.value = "keep";
    if (endpoint.disabled) endpoint.value = "";
    $("proxy-feedback").textContent = "Preview the assignment before saving. Stop the node to change routes.";
  }
  region.onchange = invalidate;
  mode.onchange = invalidate;
  endpoint.oninput = invalidate;
  dialog.onclose = () => {
    endpoint.value = "";
  };
  dialog.oncancel = (e) => {
    if (editing) e.preventDefault();
  };
  $("proxy-close").onclick = () => {
    if (!editing) dialog.close();
  };
  async function update(save: boolean) {
    if (editing) return;
    editing = true;
    const direct = mode.value === "direct";
    region.disabled =
      endpoint.disabled =
      mode.disabled =
      button("proxy-preview").disabled =
      button("proxy-save").disabled =
        true;
    const feedback = $("proxy-feedback");
    try {
      const r = await api.connections({
        action: save ? "save" : "preview",
        service,
        direct,
        uk: !direct && region.value === "gb",
        endpoint: endpoint.value,
      });
      if (r.result !== "ok") {
        feedback.textContent = problem[r.result] || "Unable to save the connection.";
        return;
      }
      if (save) {
        dialog.close();
        await refreshRoutes();
        if (service === "web") $("web-route").textContent += " · Saved for next start";
        $("route-status").textContent = "Route saved. Start the node to use it.";
        return;
      }
      const rows = r.routes.filter((a) => a.service === service);
      const assignments = rows.filter((a) => a.saved && !a.override);
      const examples = assignments
        .slice(0, 4)
        .map((a) => a.id + " → " + routeText(a))
        .join(" · ");
      const warnings = rows.filter((a) => a.id && !a.saved && a.conflict).length;
      const detail =
        service === "web"
          ? (["webshare", "decodo"].includes(rows[0]?.kind)
              ? "Sends website names for page requests and browser traffic."
              : direct ? "Uses your network for page requests and browser traffic." : "Sends checked IP addresses for page requests and browser traffic.")
          : r.changed +
            " saved accounts use this default. " +
            examples +
            " " +
            (warnings ? warnings + " unused IDs would overlap." : "");
      feedback.textContent = `${routeDescription(rows[0])} · ${detail} ${direct ? "This removes the service proxy." : ""}${running ? " Stop the node, then preview again." : ""}`;
      button("proxy-save").disabled = running;
    } catch (e) {
      feedback.textContent = errorMessage(e);
    } finally {
      editing = false;
      button("proxy-preview").disabled = false;
      endpoint.disabled = direct;
      mode.disabled = region.disabled = false;
    }
  }
  $("proxy-form").onsubmit = (e) => {
    e.preventDefault();
    void update(false);
  };
  $("proxy-save").onclick = () => void update(true);
  const summary = $("import-summary");
  function selectedRows() {
    return (
      report?.files.filter(
        (f) => f.result === "eligible" && $<HTMLInputElement>("include-" + f.index)?.checked,
      ) ?? []
    );
  }
  function summarize() {
    const n = selectedRows().length;
    button("import-start").disabled = !n || loading || (repairing && running);
    button("import-start").textContent =
      (repairing ? "Verify and move" : "Connect selected") + " (" + n + ")";
    if (repairing) {
      summary.textContent = !report?.files.length
        ? "No safe moves found. Check whether the proposed routes are available in this block."
        : running
          ? "Stop the node to apply changes. You can review them while it runs."
          : `${n} selected · Accounts keep their IDs and job limits.`;
    } else {
      summary.textContent = `${n} selected · ${(report?.files.length ?? 0) - n} skipped. Existing accounts keep their IDs and routes.`;
    }
  }
  function paintFiles() {
    $("import-rows").innerHTML = (report?.files ?? [])
      .map(
        (f) =>
          `<tr><td><label class="line"><input type="checkbox" id="include-${f.index}" ${f.result === "eligible" ? "checked" : "disabled"}><bdi>${escape(repairing ? f.route.id : f.name || "File " + (f.index + 1))}</bdi></label></td><td>${provider(f.route.service)}</td><td class="mono">${repairing ? routeText(report?.routes.find((r) => keyOf(r) === keyOf(f.route))) : escape(f.route.id) || "—"}</td><td>${f.route.id ? routeText(f.route) : "—"}</td><td id="result-${f.index}" class="${f.result === "eligible" ? "green" : "gold"}">${importLabel(f.result)}</td></tr>`,
      )
      .join("");
    summarize();
  }
  $("import-rows").onchange = summarize;
  function openReview(repair: boolean) {
    repairing = repair;
    $("import-title").textContent = repair ? "Separate shared Reddit routes" : "Import accounts";
    $("import-help").hidden = repair;
    $("repair-help").hidden = !repair;
    $("batch-first").textContent = repair ? "Account" : "File";
    $("batch-before").textContent = repair ? "Current" : "ID";
    $("batch-after").textContent = repair ? "Proposed" : "Route";
    $("import-cancel").textContent = repair ? "Stop after this account" : "Stop after this file";
    $("choose-files").textContent = repair ? "Refresh preview" : "Choose files";
    summary.textContent = "";
    files.showModal();
  }
  $("pick-import").onclick = () => openReview(false);
  $("review-routes").onclick = () => {
    openReview(true);
    button("choose-files").click();
  };
  $("import-close").onclick = () => {
    if (!loading && !staging) files.close();
  };
  files.oncancel = (e) => {
    if (loading || staging) e.preventDefault();
  };
  files.onclose = () => {
    if (report) void api.connections({ action: "discard", batch: report.batch }).catch(() => {});
    report = undefined;
    $("import-rows").replaceChildren();
    button("import-start").disabled = true;
    button("import-start").textContent = "Connect selected";
    repairing = false;
  };
  $("choose-files").onclick = async () => {
    if (loading || staging) return;
    staging = true;
    button("choose-files").disabled = button("import-start").disabled = true;
    try {
      if (repairing) {
        summary.textContent = "Checking saved routes…";
        $("import-rows").replaceChildren();
        report = undefined;
      }
      const next = await api.connections({ action: repairing ? "plan_repair" : "pick" });
      if (next.result !== "cancelled") {
        report = next;
        paintFiles();
      } else if (report) summarize();
    } catch (e) {
      summary.textContent =
        errorMessage(e) +
        (repairing ? " Refresh the route preview." : " Choose up to 64 private session files.");
    } finally {
      staging = false;
      button("choose-files").disabled = false;
    }
  };
  $("import-cancel").onclick = () => {
    stop = true;
    button("import-cancel").disabled = true;
  };
  $("import-start").onclick = async () => {
    if (!report || loading || staging || (running && repairing)) return;
    const targets = selectedRows();
    const saved = repairing ? "repaired" : "connected";
    loading = true;
    stop = false;
    button("choose-files").disabled = button("import-start").disabled = true;
    button("import-cancel").hidden = button("import-cancel").disabled = false;
    document.querySelectorAll<HTMLInputElement>("#import-rows input").forEach((i) => (i.disabled = true));
    let done = 0,
      connected = 0;
    try {
      for (const file of targets) {
        if (stop) break;
        const cell = $("result-" + file.index);
        summary.textContent = `Verifying ${done + 1} of ${targets.length} · ${connected} ${saved}`;
        cell.textContent = importLabel("working");
        try {
          const row = await api.connections({
            action: repairing ? "repair" : "import",
            batch: report.batch,
            index: file.index,
          });
          file.result = row.result;
        } catch {
          file.result = "check";
        }
        cell.textContent = importLabel(file.result);
        if (file.result === saved) connected++;
        else cell.className = "gold";
        done++;
        if (file.result === "check" || file.result === "running") break;
      }
    } finally {
      loading = false;
      button("import-cancel").hidden = true;
      button("choose-files").disabled = false;
      for (const f of report.files) {
        const box = $<HTMLInputElement>("include-" + f.index);
        box.disabled = f.result !== "eligible";
        if (box.disabled) box.checked = false;
      }
      summarize();
      const total = report.files.filter((r) => r.result === saved).length;
      const review = report.files.filter((r) => ![saved, "eligible"].includes(r.result)).length;
      summary.textContent =
        total +
        " " +
        saved +
        " · " +
        review +
        " need review · " +
        (report.files.length - review - total) +
        " remaining" +
        (report.files.some((r) => r.result === "check") ? ". Check the account list before retrying." : "");
      await afterImport();
      await refreshRoutes();
    }
  };
  return {
    refreshRoutes,
    route: (a: { service: string; id: string }) => routes.find((r) => keyOf(r) === keyOf(a)),
    all: () => routes,
    select: (key: string) => {
      selected = key;
      showRoute();
    },
    running: (v: boolean) => {
      const transitioned = v !== running;
      running = v;
      if (transitioned && repairing && files.open && !staging && !loading) summarize();
      if (v) button("proxy-save").disabled = true;
    },
  };
}
