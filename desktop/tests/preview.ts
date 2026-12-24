/// <reference types="vite/client" />
import { mockIPC } from "@tauri-apps/api/mocks";
import type { InvokeArgs } from "@tauri-apps/api/core";
import type { Account, ClaudeStatus, Preferences, Snapshot, XLoginStatus } from "../src/model.ts";
import { historyBytes, MAX_HISTORY_BYTES, type Diagnostics, type DiagnosticsRecord, type DiagnosticsSpan } from "../src/diagnostics.ts";
import type { UpdateStatus } from "../src/update.ts";

// This page is served by Vite for visual checks and is not a production entry.
// Every native command and event stays inside this synthetic fixture.
if (!import.meta.env.DEV || !["127.0.0.1", "localhost", "[::1]"].includes(location.hostname)) {
  throw new Error("The synthetic Node preview requires a local Vite development server");
}

let routesRepaired = false;
const savedProviders: Record<string, string[]> = {};
const scenarios = ["shared-routes", "fleet", "ready", "unpaired", "relay-halted", "auth-required", "pending-login", "running-local-api",
  "available", "required", "downloading", "draining", "updated", "rolled-back",
  "web-only", "web-off", "browser-downloading", "browser-off", "history-full",
  "missed-jobs", "heartbeat-late", "older-node"] as const;
type Scenario = typeof scenarios[number];
const requested = new URLSearchParams(location.search).get("scenario");
const scenario: Scenario = scenarios.includes(requested as Scenario) ? requested as Scenario : "ready";
const at = (secondsAgo = 0) => new Date(Date.now() - secondsAgo * 1000).toISOString();
let preferences: Preferences = { schema: 1, local_api_port: 8088, background: true, x_concurrency: 2, updates: "notify", resume_serving: true, serve_web: true, web_concurrency: 0, web_browser_concurrency: 0 };
let webRunning = true;
let autostart = false;
let claude: ClaudeStatus = { available: true, connected: false, pending: false };
let challenge: XLoginStatus | undefined;
const snapshot: Snapshot = {
  runtime_available: true,
  accounts_available: true,
  helper_available: true,
  codex_login_available: true,
  paired: true,
  supervised: true,
  login_pending: false,
  relay_halt_marker: false,
  web_browser: true,
  accounts: [
    { id: "research-codex", service: "codex", concurrency: 2 },
    { id: "research-x", service: "x_read", concurrency: 1, username: "researchdesk" },
    { id: "markets-x", service: "x_read", concurrency: 1, username: "marketnotes" },
    { id: "signals-x", service: "x_read", concurrency: 1, username: "signalreader" },
  ],
  local_api: { available: true, running: false, ready: false, claude_enabled: false },
  observation: {
    state: "running", updated_at: at(), last_heartbeat_at: at(), last_heartbeat_ok_at: at(4), in_flight: 1,
    unresolved_attempts: 0, drain_requested: false, relay_halted: false,
    dispatch_health: { missed_streak: 0, suspect_until: null },
    accounts: [
      { id: "research-codex", service: "codex", state: "ready", in_flight: 0 },
      { id: "research-x", service: "x_read", state: "ready", in_flight: 1, username: "researchdesk" },
      { id: "markets-x", service: "x_read", state: "ready", in_flight: 0, username: "marketnotes" },
      { id: "signals-x", service: "x_read", state: "ready", in_flight: 0, username: "signalreader" },
    ],
    services: [
      { kind: "codex", state: "ready", capacity: 2, in_flight: 0 },
      { kind: "x_read", state: "ready", capacity: 2, in_flight: 1, proof_modes: ["mpc", "relay"] },
      { kind: "web", state: "ready", capacity: 4, in_flight: 1, egress: "direct", browser: { state: "ready", capacity: 2, in_flight: 0, version: "141.0.7390.54" } },
    ],
  },
};
const observation = snapshot.observation!;
const xService = observation.services!.find(service => service.kind === "x_read")!;
const webService = observation.services!.find(service => service.kind === "web")!;
if (scenario === "fleet" || scenario === "shared-routes") {
  const names = ["northbank_notes","pixelharbour","fieldjournal","mossandstone","afterhours_lab","orbitalbrief","quayside","transitfiles","thelookup","citylens","fjordwatch","reedstudio","readingsouth","cloudmaps","signalsdaily","frostline","watermark","slowmarket","cadencepress","plainreading","brookline","lightindex","coppertree","pressdesk","folioarchive","booknook","stonebridge"];
  snapshot.accounts = names.map((username,i)=>({
    id:(i%2?"x":"r")+String(1+Math.floor(i/2)).padStart(2,"0"),
    service:i%2?"x_read":"reddit_read",concurrency:1,username
  }));
  observation.accounts=snapshot.accounts.map(({id,service},i)=>({
    id,service,state:i===2||i===13?"auth_required":i===5?"exhausted":"ready",
    in_flight:[0,7,8].includes(i)?1:0,
    reads:{
      search:{http:[2,13].includes(i)?401:i===5?429:200,at:Math.floor(Date.now()/1000)-i*82-15,served:![2,5,13].includes(i)},
      ...([3,11,19].includes(i)?{warmup_stage:"light_reads" as const,warmup_day:2,day_limit:20,day_reads:6}:{})
    }
  }));
  observation.in_flight=6;
  observation.services!.push({kind:"reddit_read",state:"ready",capacity:6,in_flight:2});
  xService.capacity=6;
  Object.assign(webService,{capacity:8,in_flight:3,egress:"proxy"});
  Object.assign(webService.browser!,{capacity:4,in_flight:2});
  Object.assign(preferences,{web_concurrency:8,web_browser_concurrency:4,x_concurrency:6});
}

if (scenario === "shared-routes") {
  snapshot.supervised=false;
  observation.state="stopped";
  observation.in_flight=0;
}
if (scenario === "unpaired") {
  snapshot.paired = false;
  snapshot.supervised = false;
  observation.state = "offline";
  observation.in_flight = 0;
  xService.in_flight = 0;
  observation.last_heartbeat_ok_at = undefined;
  observation.dispatch_health = undefined;
}
if (scenario === "relay-halted") {
  snapshot.relay_halt_marker = true;
  observation.relay_halted = true;
  observation.unresolved_attempts = 1;
  xService.proof_modes = ["mpc"];
}
if (scenario === "auth-required") {
  observation.accounts![2].state = "auth_required";
  observation.accounts![2].last_error_code = "auth_required";
}
if (scenario === "running-local-api") {
  snapshot.supervised = false;
  observation.state = "offline";
  observation.in_flight = 0;
  xService.in_flight = 0;
  snapshot.local_api = { available: true, running: true, ready: true, base_url: "http://127.0.0.1:8088/v1", claude_enabled: true };
  claude.connected = true;
  observation.last_heartbeat_ok_at = at(3600);
}
// Scarlett offered three jobs in a row that the node did not take in time,
// so it sends this device fewer jobs for a few minutes.
if (scenario === "missed-jobs") observation.dispatch_health = { missed_streak: 3, suspect_until: at(-240) };
// The node has not reached Scarlett for six minutes; one offer went missed.
if (scenario === "heartbeat-late") {
  observation.last_heartbeat_ok_at = at(370);
  observation.dispatch_health = { missed_streak: 1, suspect_until: at(60) };
}
// A node from before the fields existed reports neither.
if (scenario === "older-node") {
  observation.last_heartbeat_ok_at = undefined;
  observation.dispatch_health = undefined;
}

if (scenario === "web-only") {
  snapshot.accounts = [];
  observation.accounts = [];
  observation.in_flight = 1;
  Object.assign(xService, { state: "not_added", capacity: 0, in_flight: 0, proof_modes: undefined });
}
if (scenario === "web-off") {
  preferences.serve_web = false;
  webRunning = false;
  observation.in_flight = 1;
  Object.assign(webService, { state: "not_added", capacity: 0, in_flight: 0, egress: undefined, browser: undefined });
}
if (scenario === "browser-downloading") webService.browser = { state: "unavailable", reason: "browser_downloading", capacity: 0, in_flight: 0 };
// Windows by default, or SCARLETT_WEB_BROWSER=off: relay pages only, also after Stop.
if (scenario === "browser-off") {
  snapshot.web_browser = false;
  webService.browser = { state: "unavailable", reason: "disabled", capacity: 0, in_flight: 0 };
}

const previewNotes = { title: "Faster X proofs", date: "2026-10-12", highlights: [
  "Relay proofs finish about a second sooner on busy nodes",
  "Paused nodes show how many accepted jobs are still finishing",
  "The changelog link opens the release's own entry",
] };
const update: UpdateStatus = { version: "0.1.13", mode: "notify", phase: "idle", required: false, can_install: true, snoozed: false, stale: false, checked_at: Date.now() - 60_000 };
if (scenario === "available") Object.assign(update, { phase: "available", latest: "0.1.14", notes: previewNotes });
if (scenario === "required") {
  Object.assign(update, { phase: "available", latest: "0.1.14", notes: previewNotes, required: true });
  Object.assign(observation, { latest_release: "0.1.14", update_available: true, update_required: true });
}
if (scenario === "downloading") Object.assign(update, { phase: "downloading", latest: "0.1.14", notes: previewNotes, progress: 45 });
if (scenario === "draining") {
  Object.assign(update, { phase: "draining", latest: "0.1.14", notes: previewNotes, in_flight: 2 });
  observation.drain_requested = true;
  observation.in_flight = 2;
}
if (scenario === "updated") update.updated = { version: "0.1.13", notes: { title: "Automatic updates", date: "2026-10-09", highlights: [
  "Turn on Install updates automatically and Scarlett installs new versions when accepted jobs finish",
  "The node starts again when Scarlett opens if it was running when it closed",
  "Updates downloaded by the app no longer need approving again on Mac or Windows",
] }, offer_automatic: true };
if (scenario === "rolled-back") update.failure = { version: "0.1.14", reason: "node_exited", rolled_back: true };

const webAttempt = (index: number, secondsAgo: number, browser = false, outcome = "success"): DiagnosticsRecord => ({
  id: `preview-web-${index}`, operation: "scrape", pages: 1, proof_mode: browser ? "browser" : "relay", started_at: at(secondsAgo), outcome,
  duration_ms: browser ? 6400 : 1450, unclassified_ms: 0, missing_phases: [], spans: browser ? [
    { phase: "account_acquire", source: "node", exchange: 0, start_ms: 0, duration_ms: 3, outcome: "success" },
    { phase: "browser_fetch", source: "node", exchange: 0, start_ms: 3, duration_ms: 4900, outcome: "success" },
    { phase: "browser_upload", source: "node", exchange: 0, start_ms: 4903, duration_ms: 310, outcome: "success" },
    { phase: "helper_wall", source: "node", exchange: 1, start_ms: 4903, duration_ms: 1460, outcome: "success" },
    { phase: "report_http", source: "node", exchange: 0, start_ms: 6370, duration_ms: 25, outcome: "success" },
  ] : [
    { phase: "account_acquire", source: "node", exchange: 0, start_ms: 0, duration_ms: 3, outcome: "success" },
    { phase: "helper_wall", source: "node", exchange: 1, start_ms: 3, duration_ms: 1420, outcome },
    { phase: "report_http", source: "node", exchange: 0, start_ms: 1423, duration_ms: 25, outcome: "success" },
  ],
});
// A relay page as a busy node records it: journal, accept, helper and report
// spans, 37 in all. A browser page renders and uploads first.
const busySpans = (browser: boolean): DiagnosticsSpan[] => {
  const shift = browser ? 5210 : 0;
  const span = (phase: string, source: "node" | "helper", exchange: number, start_ms: number, duration_ms: number): DiagnosticsSpan =>
    ({ phase, source, exchange, start_ms: source === "node" && start_ms >= 249 ? start_ms + shift : start_ms, duration_ms, outcome: "success" });
  return [
    span("worker_acquire", "node", 0, 0, 0), span("account_acquire", "node", 0, 0, 4), span("journal_lock", "node", 0, 4, 0), span("journal_scan", "node", 0, 4, 1),
    span("journal_write", "node", 0, 5, 13), span("accept_http", "node", 0, 18, 231),
    ...(browser ? [span("browser_fetch", "node", 0, 0, 4900), span("browser_upload", "node", 0, 4900, 310)].map((s) => ({ ...s, start_ms: s.start_ms + 249 })) : []),
    span("worker", "node", 0, 249, 1150), span("page_wall", "node", 1, 249, 1150),
    span("request_encode", "node", 1, 347, 0), span("proof_journal_begin", "node", 1, 347, 13), span("journal_lock", "node", 0, 347, 0), span("journal_write", "node", 0, 348, 12),
    span("helper_wall", "node", 1, 360, 1000), span("helper_total", "helper", 1, 0, 980), span("x_tcp_connect", "helper", 1, 0, 28), span("control_config", "helper", 1, 28, 0),
    span("verifier_tcp_connect", "helper", 1, 28, 120), span("verifier_tls", "helper", 1, 148, 110), span("relay_session", "helper", 1, 258, 180), span("relay_authorization", "helper", 1, 258, 180),
    span("x_tls_ready", "helper", 1, 258, 180), span("ot_ready", "helper", 1, 258, 1), span("request_sent", "helper", 1, 440, 0), span("response_first_byte", "helper", 1, 610, 0),
    span("response_complete", "helper", 1, 700, 0), span("proof_finalize", "helper", 1, 700, 250), span("proof_journal_complete", "node", 1, 1360, 21), span("journal_lock", "node", 0, 1381, 0),
    span("journal_write", "node", 0, 1381, 15), span("journal_lock", "node", 0, 1396, 0), span("journal_write", "node", 0, 1396, 14), span("report_prepare", "node", 0, 1410, 0),
    span("journal_lock", "node", 0, 1410, 0), span("journal_write", "node", 0, 1410, 13), span("report_http", "node", 0, 1423, 25), span("journal_lock", "node", 0, 1448, 0),
    span("journal_write", "node", 0, 1448, 10),
  ];
};
const busyAttempt = (index: number, secondsAgo: number, browser: boolean): DiagnosticsRecord => ({
  ...webAttempt(index, secondsAgo, browser), duration_ms: 1460 + (browser ? 5210 : 0), spans: busySpans(browser),
});
const diagnostics: Diagnostics = {
  available: true,
  snapshot: {
    version: 1, updated_at: at(),
    summaries: [
      { operation: "search", pages: 1, proof_mode: "relay", samples: 18, p50_ms: 2340, p95_ms: 4120, newest_at: at(25) },
      { operation: "profile", pages: 1, proof_mode: "mpc", samples: 7, p50_ms: 5280, p95_ms: 6910, newest_at: at(75) },
      { operation: "codex", pages: 1, proof_mode: "none", samples: 5, p50_ms: 8340, p95_ms: 12800, newest_at: at(140) },
      { operation: "scrape", pages: 1, proof_mode: "relay", samples: 37, p50_ms: 1450, p95_ms: 2980, newest_at: at(12) },
      { operation: "scrape", pages: 1, proof_mode: "browser", samples: 4, p50_ms: 6400, p95_ms: 9100, newest_at: at(600) },
    ],
    attempts: [
      { id: "preview-codex", operation: "codex", pages: 1, proof_mode: "none", started_at: at(140), outcome: "success", duration_ms: 8340, unclassified_ms: 0, missing_phases: [], spans: [
        { phase: "account_acquire", source: "node", exchange: 0, start_ms: 0, duration_ms: 4, outcome: "success" },
        { phase: "worker", source: "node", exchange: 0, start_ms: 4, duration_ms: 8310, outcome: "success" },
        { phase: "report_http", source: "node", exchange: 0, start_ms: 8314, duration_ms: 26, outcome: "success" },
      ] },
      { id: "preview-profile", operation: "profile", pages: 1, proof_mode: "mpc", started_at: at(75), outcome: "success", duration_ms: 5280, unclassified_ms: 0, missing_phases: [], spans: [
        { phase: "account_acquire", source: "node", exchange: 0, start_ms: 0, duration_ms: 5, outcome: "success" },
        { phase: "helper_wall", source: "node", exchange: 1, start_ms: 5, duration_ms: 5250, outcome: "success" },
        { phase: "response_first_byte", source: "helper", exchange: 1, start_ms: 4300, duration_ms: 0, outcome: "success" },
        { phase: "proof_finalize", source: "helper", exchange: 1, start_ms: 4600, duration_ms: 540, outcome: "success" },
        { phase: "report_http", source: "node", exchange: 0, start_ms: 5255, duration_ms: 25, outcome: "success" },
      ] },
      { id: "preview-search", operation: "search", pages: 1, proof_mode: "relay", started_at: at(25), outcome: "success", duration_ms: 2340, unclassified_ms: 0, missing_phases: [], spans: [
        { phase: "account_acquire", source: "node", exchange: 0, start_ms: 0, duration_ms: 5, outcome: "success" },
        { phase: "pacing_wait", source: "node", exchange: 1, start_ms: 5, duration_ms: 750, outcome: "success" },
        { phase: "helper_wall", source: "node", exchange: 1, start_ms: 755, duration_ms: 1560, outcome: "success" },
        { phase: "relay_authorization", source: "helper", exchange: 1, start_ms: 0, duration_ms: 420, outcome: "success" },
        { phase: "response_first_byte", source: "helper", exchange: 1, start_ms: 780, duration_ms: 0, outcome: "success" },
        { phase: "response_complete", source: "helper", exchange: 1, start_ms: 940, duration_ms: 0, outcome: "success" },
        { phase: "report_http", source: "node", exchange: 0, start_ms: 2315, duration_ms: 25, outcome: "success" },
      ] },
    ],
  },
};

// Web pages in the last day, one failed. A busy node keeps only as many
// attempts as fit its size bound, about 175 pages of 37 spans, so the served
// count then starts at the oldest one kept.
const history = diagnostics.snapshot!;
if (scenario === "history-full")
  for (let i = 0; ; i++) {
    const next = busyAttempt(100 + i, 60 + i * 90, i % 9 === 0);
    if (historyBytes([...history.attempts, next]) > MAX_HISTORY_BYTES) break;
    history.attempts.push(next);
  }
else
  history.attempts.push(webAttempt(1, 3000, true), webAttempt(2, 1800), webAttempt(3, 900, false, "web_fetch_failed"), webAttempt(4, 600, true), webAttempt(5, 300), webAttempt(6, 12));
history.attempts.sort((a, b) => Date.parse(a.started_at) - Date.parse(b.started_at));

const args = (payload?: InvokeArgs): Record<string, unknown> => payload && !Array.isArray(payload) && !(payload instanceof ArrayBuffer) ? payload as Record<string, unknown> : {};
const text = (payload: Record<string, unknown>, name: string) => String(payload[name] ?? "");
function saveX(id: string, replace: boolean, aged = false) {
  if (!/^[a-z0-9_-]{1,32}$/.test(id)) throw "invalid_input";
  const found = snapshot.accounts.find(account => account.id === id && account.service === "x_read");
  if (replace && !found) throw "invalid_input";
  if (!replace && found) throw "duplicate_account";
  if (!found) snapshot.accounts.push({ id, service: "x_read", concurrency: 1, username: "previewreader" });
  const health = observation.accounts!.find(account => account.id === id && account.service === "x_read");
  if (health) { health.state = "ready"; health.last_error_code = undefined; }
  else observation.accounts!.push({
    id,
    service: "x_read",
    state: "ready",
    in_flight: 0,
    username: "previewreader",
    reads: aged ? { warmup_stage: "seasoned", day_reads: 0, day_limit: 500 } : { warmup_stage: "cooloff" },
  });
}

mockIPC((command, payload) => {
  const data = args(payload);
  switch (command) {
    case "manage_connections": {
      const request=data.request as {action:string;service:string;uk:boolean;direct:boolean;index:number;endpoint?:string;second?:string;keep?:string;keepSecond?:string};
      const providers = { ...savedProviders };
      if (["preview", "save"].includes(request.action)) {
        const kind = (endpoint?: string) => {
          if (!endpoint) return "";
          const host = new URL(endpoint).hostname;
          return host === "gate.decodo.com" ? "decodo" : host === "p.webshare.io" ? "webshare" : "custom";
        };
        try {
          const picked = request.direct ? ["direct"] : [request.keep || kind(request.endpoint), request.keepSecond || kind(request.second)].filter(Boolean);
          if (!picked.length || new Set(picked).size !== picked.length) return {result:"invalid"};
          providers[request.service] = picked;
          if (request.action === "save") savedProviders[request.service] = picked;
        } catch {
          return { result: "invalid" };
        }
      }
      if(request.action==="reddit_start") return {result:"pending"};
      if(request.action==="reddit_finish") return {result:"updated"};
      const routes=["web","x_read","reddit_read"].flatMap(service=>
        Array.from({length:service==="web"?1:33},(_,i)=>{
          const id=i?service[0]+String(i).padStart(2,"0"):"";
          const proposed=request.service===service;
          const [first,second]=providers[service] ?? [scenario==="fleet" || scenario==="shared-routes" ? "webshare" : "direct"];
          const kind=i && i%2===0 && second ? second : first;
          const number=kind!=="webshare"||service==="web"?0:(service==="x_read"?100:200)+Math.max(i,1);
          return {service,id,number,uk:proposed?request.uk:kind==="webshare",kind,second:i?"":second,override:false,conflict:"",saved:snapshot.accounts.some(a=>a.id===id&&a.service===service)};
        }));
      if(scenario==="shared-routes"){
        const candidates=routes.filter(r=>r.service==="reddit_read" && r.saved && ["r09","r10","r11","r12","r13","r14"].includes(r.id));
        const proposed=candidates.map((r,index)=>({index,route:{...r,override:true},result:"eligible"}));
        for(const r of routes.filter(r=>r.service==="reddit_read"&&r.saved)){
          r.override=true;
          if(!routesRepaired && (r.id==="r01" || candidates.includes(r))){
            r.conflict="reddit_read/"+(r.id==="r01"?"r14":"r01");
            r.number=201;
          }
        }
        if(request.action==="plan_repair") return {routes,files:proposed,result:"ok",batch:2,changed:0};
        if(request.action==="repair"){
          routesRepaired=true;
          return {result:"repaired"};
        }
      }
      const free=routes.filter(r=>r.id&&!r.saved);
      const files=["eligible","eligible","duplicate","invalid"].map((result,index)=>({index,result,route:free[index]}));
      if(request.action==="import"){
        const r=free[0];
        saveX(r.id,false);
        return {result:"connected"};
      }
      return {routes,files,result:"ok",batch:1,changed:routes.filter(r=>r.saved&&r.service===request.service).length};
    }

    case "desktop_preferences": return structuredClone(preferences);
    case "save_desktop_preferences": preferences = structuredClone(data.data as Preferences); return null;
    case "desktop_autostart": return autostart;
    case "set_desktop_autostart": autostart = !!data.enabled; return null;
    case "desktop_status":
      observation.updated_at = new Date(Date.now() + 1).toISOString();
      // A connected node keeps hearing back from Scarlett.
      if (snapshot.supervised && observation.last_heartbeat_ok_at && scenario !== "heartbeat-late") observation.last_heartbeat_ok_at = at(4);
      snapshot.web_enabled = preferences.serve_web;
      snapshot.web_restart_pending = snapshot.supervised && webRunning !== preferences.serve_web;
      return structuredClone(snapshot);
    case "desktop_diagnostics": return structuredClone(diagnostics);
    case "claude_status": return structuredClone(claude);
    case "open_network": case "quit_desktop": return null;
    case "update_status": update.mode = preferences.updates; return structuredClone(update);
    case "update_check": update.checked_at = Date.now(); return null;
    case "update_install": Object.assign(update, { phase: "downloading", progress: 0 }); return null;
    case "update_cancel": Object.assign(update, { phase: "available", progress: null, in_flight: null }); return null;
    case "update_later": update.snoozed = !update.required; return null;
    case "update_ack": return null;
    case "update_dismiss": if (text(data, "notice") === "updated") update.updated = null; else update.failure = null; return null;
    case "set_web_serving": preferences.serve_web = !!data.enabled; return null;
    case "set_update_mode": preferences.updates = text(data, "mode") === "automatic" ? "automatic" : "notify"; return null;
    case "pair_node": if (!text(data, "code")) throw "invalid_input"; snapshot.paired = true; return null;
    case "control_node": {
      const action = text(data, "action");
      if (action === "start" && !snapshot.paired) throw "not_paired";
      if (action === "start" && snapshot.local_api?.running) throw "mode_conflict";
      if (action === "start" || action === "stop") snapshot.supervised = action === "start";
      if (action === "start") webRunning = preferences.serve_web;
      observation.state = snapshot.supervised ? "running" : "offline";
      observation.drain_requested = action === "pause";
      if (action === "stop") {
        observation.in_flight = 0;
        for (const account of observation.accounts!) account.in_flight = 0;
        for (const service of observation.services!) service.in_flight = 0;
      }
      return null;
    }
    case "resume_relay": snapshot.relay_halt_marker = false; observation.relay_halted = false; xService.proof_modes = ["mpc", "relay"]; return null;
    case "connect_codex": snapshot.login_pending = true; return null;
    case "cancel_login": snapshot.login_pending = false; return null;
    case "connect_x": case "reconnect_x": saveX(text(data, "id"), command === "reconnect_x", command === "connect_x" && data.aged === true); return null;
    case "browser_profiles": return [
      { id: "preview-chrome", browser: "chrome", label: "Chrome · Research profile" },
      { id: "preview-firefox", browser: "firefox", label: "Firefox · Personal profile" },
    ];
    case "import_x_profile": case "reimport_x_profile":
      if (!data.consent || !text(data, "profile")) throw "invalid_input";
      saveX(text(data, "id"), command === "reimport_x_profile", command === "import_x_profile" && data.aged === true); return null;
    case "start_x_login":
      challenge = { status: "pending", id: text(data, "id"), challenge_id: "preview-challenge", method: "email", destination: "preview@example.invalid", expires_at: new Date(Date.now() + 900_000).toISOString() };
      return structuredClone(challenge);
    case "continue_x_login":
      if (!challenge || text(data, "challengeId") !== challenge.challenge_id || !text(data, "code")) throw "invalid_input";
      saveX(challenge.id!, snapshot.accounts.some(account => account.id === challenge!.id && account.service === "x_read"));
      challenge = undefined; return { status: "updated" } satisfies XLoginStatus;
    case "cancel_x_login": challenge = undefined; return null;
    case "remove_account": {
      const matches = (account: Pick<Account, "service" | "id">) => account.id === text(data, "id") && account.service === text(data, "service");
      snapshot.accounts = snapshot.accounts.filter(account => !matches(account));
      observation.accounts = observation.accounts!.filter(account => !matches(account as Account));
      return null;
    }
    case "control_local_api": {
      const running = text(data, "action") === "start";
      if (running && snapshot.supervised) throw "mode_conflict";
      const mode = data.claude as { mode?: string; key?: string } | undefined;
      snapshot.local_api = { available: true, running, ready: running, base_url: running ? `http://127.0.0.1:${Number(data.port) || 8088}/v1` : null, claude_enabled: running && (claude.connected || mode?.mode === "api_key") };
      return null;
    }
    case "control_claude": claude = { available: true, connected: false, pending: text(data, "action") === "connect" }; return null;
    case "local_api_key": return "preview-only-key-with-no-service";
    default: throw new Error(`Unmocked preview command: ${command}`);
  }
}, { shouldMockEvents: true });

type PreviewCall = { command: string; payload: unknown };
const calls: PreviewCall[] = [];
const redact = (value: unknown): unknown => {
  if (Array.isArray(value)) return value.map(redact);
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(Object.entries(value).map(([name, entry]) => [name, /^(code|authToken|ct0|endpoint|session|password|key|claudeKey)$/i.test(name) ? "[redacted]" : redact(entry)]));
};
const internals = (window as unknown as { __TAURI_INTERNALS__: { invoke: (command: string, payload?: InvokeArgs) => Promise<unknown> } }).__TAURI_INTERNALS__;
const mockedInvoke = internals.invoke;
const state = document.getElementById("preview-fixture-state")!;
internals.invoke = async (command, payload) => {
  calls.push({ command, payload: redact(payload) });
  state.dataset.commandCount = String(calls.length);
  state.dataset.lastCommand = command;
  return mockedInvoke(command, payload);
};
Object.defineProperty(window, "__NODE_UI_PREVIEW__", { value: Object.freeze({ scenario, get calls() { return structuredClone(calls); }, get snapshot() { return structuredClone(snapshot); } }) });
state.dataset.scenario = scenario;

await import("../src/main.ts");
if (scenario === "pending-login") {
  // Drive the same form as a user so challenge rendering stays in main.ts.
  await new Promise<void>(resolve => requestAnimationFrame(() => resolve()));
  document.getElementById("add-account")!.click();
  for (const id of ["connect-accounts", "x-login-panel"]) {
    const panel = document.getElementById(id);
    if (panel instanceof HTMLDetailsElement) panel.open = true;
  }
  (document.getElementById("x-login-id") as HTMLInputElement).value = "research-x";
  (document.getElementById("x-login-username") as HTMLInputElement).value = "researchdesk";
  (document.getElementById("x-login-password") as HTMLInputElement).value = "synthetic-preview-password";
  (document.getElementById("x-login-reconnect") as HTMLInputElement).checked = true;
  (document.getElementById("x-login-form") as HTMLFormElement).requestSubmit();
}
state.dataset.ready = "true";
