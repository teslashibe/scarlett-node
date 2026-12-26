import assert from "node:assert/strict";
import test from "node:test";
import { SocialLoginService } from "../src/service.js";
import { createServer } from "../src/server.js";
import { currentLoginBudget } from "../src/runtime/login-budget.js";

const input = {
  platform: "x",
  profile_key: "signup-fixture",
  proxy_url: "http://user:pass@proxy.invalid:8080",
  proxy_lease: "sticky-endpoint-1",
  phone_number: "2025550142",
};

test("signup capability and dispatch preserve per-account network affinity and attempts", async () => {
  let calls = 0;
  const service = new SocialLoginService({ runtime: {
    attachLoginMeta(result) { result.status = result.ok ? "verified" : "signup_failed"; },
    runBrowserSignup: async (platform, details, proxy, profile, signal) => {
      calls++;
      assert.equal(platform, "x");
      assert.deepEqual(details, { phoneNumber: "2025550142" });
      assert.equal(proxy, "http://user:pass@proxy.invalid:8080/");
      assert.match(profile, /^[a-f0-9]{64}$/);
      assert.equal(signal.aborted, false);
      currentLoginBudget().use("browser");
      return { ok: true, cookies: { auth_token: "auth", ct0: "csrf" }, session: { auth_token: "auth", ct0: "csrf" } };
    },
    drainRuntime: async () => {},
  } });
  assert.equal(service.capabilities().account_signup, 1);
  assert.deepEqual(service.capabilities().signup_platforms, ["x", "reddit"]);
  const { status, result } = await service.signup(input);
  assert.equal(status, 200);
  assert.equal(result.ok, true);
  assert.deepEqual(result.attempts, { browser: 1, credential: 0, solver: 0, complete: true });
  assert.equal(calls, 1);
  await assert.rejects(service.signup({ ...input, proxy_url: "" }), error => error.code === "invalid_request");
  await assert.rejects(service.signup({ ...input, platform: "facebook" }), error => error.code === "unsupported_platform");
  await service.shutdown();
});

test("HTTP signup action is bearer protected and bounded route requires a budget", async () => {
  let calls = 0;
  const fake = {
    health: () => ({}),
    signup: async (request) => {
      calls++;
      assert.equal(request.profile_key, "http-fixture");
      return { status: 200, result: { ok: true } };
    },
  };
  const server = createServer(fake, "test-bearer");
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  try {
    const url = `http://127.0.0.1:${server.address().port}`;
    const unauthorized = await fetch(`${url}/v1/signup`, { method: "POST", body: "{}" });
    assert.equal(unauthorized.status, 401);
    const missingBudget = await fetch(`${url}/v1/signup/bounded`, {
      method: "POST",
      headers: { authorization: "Bearer test-bearer", "content-type": "application/json" },
      body: JSON.stringify(input),
    });
    assert.equal(missingBudget.status, 400);
    const accepted = await fetch(`${url}/v1/signup`, {
      method: "POST",
      headers: { authorization: "Bearer test-bearer", "content-type": "application/json" },
      body: JSON.stringify({ ...input, profile_key: "http-fixture" }),
    });
    assert.equal(accepted.status, 200);
    assert.equal(calls, 1);
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});
