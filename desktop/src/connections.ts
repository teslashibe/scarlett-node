import { api } from "./api.ts";
import { errorMessage } from "./model.ts";
import { icon, logo } from "./icons.ts";
import {
  importLabel,
  provider,
  routeText,
  webshareEndpoint,
  providerName,
  providerOrder,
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
    "A saved account would share a session or has an unknown route. Review its assignment.",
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
    decodo = $<HTMLInputElement>("decodo-endpoint"),
    keepWS = $<HTMLInputElement>("keep-webshare"),
    keepDecodo = $<HTMLInputElement>("keep-decodo"),
    mode = $<HTMLSelectElement>("route-type");
  const region = $<HTMLSelectElement>("region");
  const files = popup("import-dialog");
  function showRoute() {
    const r = routes.find((a) => keyOf(a) === selected);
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
    const sections = (["web", "x_read", "reddit_read"] as const).map((s) => {
      const base = routes.find((r) => r.service === s && !r.id);
      const rows = routes.filter((r) => r.service === s && r.id).sort((a, b) => a.id.localeCompare(b.id));
      const saved = rows.filter((r) => r.saved);
      const own = saved.filter((r) => r.override).length;
      const clashes = saved.filter((r) => r.conflict).length;
      const tags = [base?.kind, base?.second].filter(Boolean).map((k) =>
        `<span class="provider-tag">${providerName(k)}</span>`).join("");
      const note = s === "web"
        ? base?.second ? "Assigned by website" : "Page requests and browser traffic"
        : [saved.length + (saved.length === 1 ? " account" : " accounts"), own && own + " with saved routes",
          clashes && clashes + " shared", base?.second && "Assigned by account ID"].filter(Boolean).join(" · ");
      const slots = rows.map((r) =>
        `<button class="slot ${r.saved ? "used" : ""} ${r.override ? "over" : ""} ${r.conflict ? "clash" : ""}" data-slot="${escape(keyOf(r))}" title="${escape(r.id)} · ${routeDescription(r)}${r.conflict ? " · overlapping route" : ""}">${escape(r.id)}<span>${r.number || routeText(r)}</span></button>`
      ).join("");
      return `<section class="group">
        <div class="spread wrap"><div class="flex">${s === "web" ? icon("globe") : logo(s[0])}<h3>${provider(s)}</h3>${tags}</div>
        <button class="btn" data-edit="${s}" aria-label="Configure ${provider(s)}">Configure</button></div>
        <p class="small ${clashes ? "gold" : ""}">${note}</p>
        ${s === "web" ? "" : `<details class="assignment-list"><summary>Account assignments</summary><div class="map">${slots}</div>
        <p class="small">Green marks saved accounts, blue marks saved overrides and amber marks shared sessions</p></details>`}
        </section>`;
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
      $("route-status").textContent = "";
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
  let base: Route | undefined;
  function configure(s: Service) {
    service = s;
    base = routes.find((r) => r.service === s && !r.id);
    region.value = "keep";
    $("proxy-title").textContent = provider(service) + " proxy";
    $("custom-proxy").hidden = s !== "web";
    mode.value = base?.second ? "both" : base?.kind === "decodo" ? "decodo"
      : s === "web" && base?.kind === "custom" ? "custom" : "webshare";
    keepWS.checked = [base?.kind, base?.second].includes("webshare");
    keepDecodo.checked = [base?.kind, base?.second].includes("decodo");
    endpoint.value = decodo.value = "";
    invalidate();
    dialog.showModal();
  }
  function fields() {
    const order = providerOrder(mode.value, base);
    const custom = mode.value === "custom";
    const ws = order.includes("webshare");
    const dc = order.includes("decodo");
    $("webshare-fields").hidden = !ws && !custom;
    $("decodo-fields").hidden = !dc;
    $("keep-webshare-label").hidden = !ws || ![base?.kind, base?.second].includes("webshare");
    $("keep-decodo-label").hidden = !dc || ![base?.kind, base?.second].includes("decodo");
    $("endpoint-label").hidden = !custom && (!ws || keepWS.checked);
    $("decodo-label").hidden = !dc || keepDecodo.checked;
    $("endpoint-title").textContent = custom ? "HTTP proxy URL" : "Webshare URL";
    endpoint.placeholder = custom ? "http://username:password@host:port" : "http://username:password@p.webshare.io:80";
    endpoint.disabled = editing || Boolean($("endpoint-label").hidden);
    decodo.disabled = editing || Boolean($("decodo-label").hidden);
    endpoint.maxLength = order[1] === "webshare" ? 4031 : 4096;
    decodo.maxLength = order[1] === "decodo" ? 4031 : 4096;
    $("region-label").hidden = !ws || keepWS.checked;
    if ($("region-label").hidden) region.value = "keep";
    mode.disabled = region.disabled = keepWS.disabled = keepDecodo.disabled = editing;
    button("proxy-preview").disabled = editing;
    const social = service !== "web";
    const help = [];
    if (order.length === 0) help.push("This removes the default proxy. Requests will use this device’s network.");
    else if (custom) help.push("Custom proxies receive the checked website IP address.");
    else if (!social) help.push("Webshare and Decodo receive website names for page requests and browser traffic.");
    else {
      if (ws && !keepWS.checked) help.push("Use a separate Webshare session range for each source.");
      if (dc && !keepDecodo.checked) help.push("Use a Decodo base username without a session ID.");
      if (service === "reddit_read") help.push("Saved Reddit overrides stay in place.");
    }
    if (order.length === 2) help.push(social
      ? "Odd account numbers use " + providerName(order[0]) + " and even numbers use " + providerName(order[1]) + "."
      : "Each site stays with one provider.");
    $("proxy-help").textContent = help.join(" ");
  }
  function invalidate() {
    button("proxy-save").disabled = true;
    fields();
    $("proxy-feedback").textContent = running ? "Stop the node before saving." : "Preview to check assignments before saving.";
  }
  region.onchange = keepWS.onchange = keepDecodo.onchange = invalidate;
  mode.onchange = () => {
    if (mode.value === "custom" || $("endpoint-title").textContent === "HTTP proxy URL") endpoint.value = "";
    invalidate();
  };
  endpoint.oninput = decodo.oninput = invalidate;
  dialog.onclose = () => {
    endpoint.value = decodo.value = "";
  };
  dialog.oncancel = (e) => {
    if (editing) e.preventDefault();
  };
  $("proxy-close").onclick = () => {
    if (!editing) dialog.close();
  };
  async function update(save: boolean) {
    if (editing) return;
    const direct = mode.value === "direct";
    const feedback = $("proxy-feedback");
    const order = providerOrder(mode.value, base);
    const values = order.map((kind) => {
      const keep = kind === "webshare" ? keepWS.checked : kind === "decodo" && keepDecodo.checked;
      const url = kind === "decodo" ? decodo.value.trim() : endpoint.value.trim();
      return { kind, keep: keep ? kind : "", url: keep ? "" : url };
    });
    for (const {kind, keep, url} of values) {
      if (keep) continue;
      try {
        const host = new URL(url).hostname.toLowerCase().replace(/\.$/, "");
        const actual = webshareEndpoint(url) ? "webshare" : host === "gate.decodo.com" ? "decodo" : "custom";
        if (kind !== actual) throw new Error();
      } catch {
        feedback.textContent = "Check the " + providerName(kind) + " URL, including its hostname and port.";
        return;
      }
    }
    editing = true;
    button("proxy-save").disabled = true;
    fields();
    try {
      const r = await api.connections({
        action: save ? "save" : "preview",
        service, direct,
        uk: !direct && region.value === "gb",
        endpoint: values[0]?.url ?? "",
        second: values[1]?.url ?? "",
        keep: values[0]?.keep ?? "",
        keepSecond: values[1]?.keep ?? "",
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
      const detail = service === "web"
        ? "Applies to page requests and browser traffic."
        : [assignments.length + (assignments.length === 1 ? " saved account" : " saved accounts"), examples,
           warnings ? warnings + " unused IDs would overlap." : ""].filter(Boolean).join(" · ");
      feedback.textContent = [routeDescription(rows[0]), detail, running ? "Stop the node, then preview again." : ""].filter(Boolean).join(" · ");
      button("proxy-save").disabled = running;
    } catch (e) {
      feedback.textContent = errorMessage(e);
    } finally {
      editing = false;
      fields();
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
