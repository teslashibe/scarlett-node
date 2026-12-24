import test from "node:test";
import assert from "node:assert/strict";
import {
  accountRow,
  keyOf,
  routeDescription,
  routeSource,
  routeText,
  webshareEndpoint,
  providerOrder,
  providerName,
  suggest,
  type Route,
} from "../src/connection-model.ts";
import type { Account, Snapshot, AccountHealth } from "../src/model.ts";
import { layout } from "../src/layout.ts";

const x: Account = { service: "x_read", id: "x01", username: "fixture", concurrency: 1 };
const saved: Route = {
  ...x,
  kind: "webshare",
  uk: true,
  number: 104,
  saved: true,
  override: false,
  conflict: "",
};
function snapshot(health: Partial<AccountHealth>, state = "running"): Snapshot {
  return {
    supervised: true,
    runtime_available: true,
    accounts_available: true,
    helper_available: true,
    codex_login_available: false,
    login_pending: false,
    paired: true,
    accounts: [x],
    observation: { state, accounts: [{ ...x, ...health }] },
  };
}
test("Account status and read failures are independent", () => {
  const s = snapshot({
    state: "ready",
    reads: {
      search: { at: 20, served: true, http: 200, gate: true },
      post: { at: 19, served: true, http: 200 },
    },
  });
  const row = accountRow(s, x, false, saved);
  assert.equal(row.status, "Ready");
  assert.equal(row.failed, true);
  assert.equal(row.latest?.at, 20);
  assert.equal(row.attention, true);
  assert.equal(row.needsLogin, false);
  assert.equal(accountRow(s, x, true, saved).latest, undefined);
});
test("Account filters ignore stale reads and respect pending login checks", () => {
  const s = snapshot({ state: "auth_required", reads: { warmup_stage: "light_reads" } }, "offline");
  assert.equal(accountRow(s, x, false).status, "Expired");
  assert.equal(accountRow(s, x, false).warm, false);
  assert.equal(accountRow(s, x, true).attention, false);
  const newer = snapshot({ state: "auth_required", username: "different" });
  assert.equal(accountRow(newer, x, false).attention, false);
  assert.equal(
    accountRow(snapshot({ state: "ready", reads: { warmup_stage: "cooloff" } }), x, false).warm,
    true,
  );
});
test("New IDs avoid reserved sticky sessions and enforce the provider cap", () => {
  const clash = { ...saved, saved: false, id: "x02", conflict: "reddit_read/r01" };
  assert.equal(suggest("x_read", [x], [saved, clash]), "x03");
  assert.equal(suggest("reddit_read", [x], [saved, clash]), "r01");
  assert.equal(
    suggest(
      "x_read",
      Array.from({ length: 32 }, (_, i) => ({ ...x, id: "custom" + i })),
      [],
    ),
    "",
  );
  assert.equal(accountRow(snapshot({ state: "ready" }), x, false, clash).attention, true);
  assert.notEqual(keyOf(x), keyOf({ ...x, service: "reddit_read" }));
});
test("Webshare labels stay consistent across service defaults and saved overrides", () => {
  assert.equal(routeText(), "Unknown");
  assert.equal(routeText({ ...saved, kind: "direct" }), "Direct");
  assert.equal(routeText(saved), "WS 104");
  assert.equal(routeDescription({ ...saved, number: 0 }), "Webshare · United Kingdom · Rotating");
  assert.equal(routeText({ ...saved, number: 0 }), "WS Rotate");
  assert.equal(routeText({ ...saved, override: true }), "WS 104");
  assert.equal(routeText({ ...saved, service: "reddit_read", override: true, uk: false }), "WS 104");
  assert.equal(routeSource(saved), "Service default");
  assert.equal(routeSource({ ...saved, override: true }), "Saved override");
});
test("The operator workspace includes a single control for each operation", () => {
  const ids = Array.from(layout.matchAll(/ id="([^"]+)"/g), (m) => m[1]);
  assert.equal(new Set(ids).size, ids.length);
  for (const id of [
    "web-preset",
    "edit-web",
    "endpoint",
    "region",
    "x-login-form",
    "x-challenge-form",
    "reddit-form",
    "pick-import",
    "import-start",
    "proxy-save",
    "query",
    "account-view",
    "details",
  ])
    assert.ok(ids.includes(id));
  assert.match(layout, /type="password" id="endpoint"/);
});

test("The account list flags unreachable routes and failed reads without assuming an expired login", () => {
  const down = accountRow(snapshot({ state: "unreachable" }), x, false);
  assert.equal(down.status, "Unavailable");
  assert.equal(down.attention, true);
  const failed = accountRow(
    snapshot({
      state: "ready",
      reads: { search: { http: 404, at: 33, served: false } },
    }),
    x,
    false,
  );
  assert.equal(failed.attention, true);
  assert.equal(failed.needsLogin, false);
  assert.equal(failed.search404, true);
  assert.equal(failed.status, "Ready");
});

test("A success in one operation cannot clear a different read issue", () => {
  const s = snapshot({
    state: "ready",
    reads: {
      search: { at: 30, http: 404, served: false },
      profile: { at: 31, http: 200, served: true },
    },
  });
  const row = accountRow(s, x, false);
  assert.equal(row.latest?.at, 31);
  assert.equal(row.failed, false);
  assert.equal(row.issues, 1);
  assert.equal(row.search404, true);
  assert.equal(accountRow(s, x, true).search404, false);
  assert.equal(row.attention, true);
  assert.equal(row.needsLogin, false);
  assert.equal(accountRow(s, x, true).issues, 0);
  assert.equal(
    accountRow(
      snapshot({
        state: "ready",
        reads: {
          search: { at: 32, http: 200, served: true },
          profile: { at: 31, http: 200, served: true },
        },
      }),
      x,
      false,
    ).attention,
    false,
  );
});

test("Route review has separate current and proposed columns", () => {
  for (const id of ["review-routes", "route-shared", "batch-before", "batch-after", "repair-help"])
    assert.ok(layout.includes('id="' + id + '"'));
});

test("Decodo web routes never show a Webshare session or its UK override", () => {
  assert.equal(routeDescription({ ...saved, service: "web", kind: "decodo" }), "Decodo");
  assert.equal(webshareEndpoint("http://P.WEBSHARE.io.:80"), true);
  assert.equal(webshareEndpoint("http://gate.decodo.com:7000"), false);
  assert.equal(webshareEndpoint("http://p.webshare.io.other.example:80"), false);
  assert.equal(webshareEndpoint(""), false);
});

test("Every source can retain either provider when adding or removing the other", () => {
  for (const service of ["web", "x_read", "reddit_read"] as const) {
    const route = { ...saved, service, kind: "decodo" };
    assert.equal(routeText(route), "Decodo");
    assert.equal(routeDescription({ ...route, second: "webshare" }), "Decodo + Webshare");
    assert.deepEqual(providerOrder("both", route), ["decodo", "webshare"]);
    assert.deepEqual(providerOrder("both", { ...saved, service }), ["webshare", "decodo"]);
    assert.deepEqual(providerOrder("webshare", route), ["webshare"]);
    assert.deepEqual(providerOrder("decodo", saved), ["decodo"]);
    assert.deepEqual(providerOrder("direct", route), []);
    assert.equal(providerName("http://untrusted"), "Unknown");
  }
});
