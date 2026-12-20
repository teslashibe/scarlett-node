import assert from "node:assert/strict";
import test from "node:test";
import { advanceSignupState, randomSignupDetails, redditSignupCookies, SIGNUP_SELECTORS, xSignupCookies } from "../src/signup/state.js";

const jwt = (sub) => `header.${Buffer.from(JSON.stringify({ sub })).toString("base64url")}.signature`;
const cookie = (name, value, domain) => ({ name, value, domain, path: "/", secure: true });

test("signup selectors cover native X and Reddit onboarding fields", () => {
  for (const platform of ["x", "reddit"]) {
    for (const [field, selector] of Object.entries(SIGNUP_SELECTORS[platform])) {
      assert.ok(selector.includes("input"), `${platform} ${field}`);
    }
  }
  assert.match(SIGNUP_SELECTORS.x.otp, /verfication_code/);
  assert.match(SIGNUP_SELECTORS.reddit.email, /register-email/);
});

test("signup state transitions reject duplicate or out-of-order completion", () => {
  let state = advanceSignupState("start", "form");
  state = advanceSignupState(state, "submitted");
  state = advanceSignupState(state, "submitted");
  state = advanceSignupState(state, "submitted");
  assert.equal(state, "finishing");
  assert.equal(advanceSignupState(state, "verified"), "complete");
  assert.throws(() => advanceSignupState("identity", "verified"));
  assert.throws(() => advanceSignupState("complete", "submitted"));
});

test("generated onboarding identity uses short Reddit usernames and adult birth dates", () => {
  const details = randomSignupDetails();
  assert.ok(details.username.length <= 16);
  assert.match(details.username, /^sn[a-f0-9]+$/);
  assert.ok(Number(details.year) <= 2002);
  assert.ok(details.password.length >= 24);
});

test("X cookie validation requires both cookies on an X domain", () => {
  assert.deepEqual(xSignupCookies([
    cookie("auth_token", "auth", ".x.com"),
    cookie("ct0", "csrf", ".x.com"),
    cookie("unrelated", "secret", ".example.org"),
  ]), { auth_token: "auth", ct0: "csrf" });
  assert.equal(xSignupCookies([cookie("auth_token", "auth", ".x.com")]), null);
  assert.equal(xSignupCookies([cookie("auth_token", "auth", "x.com.evil.invalid"), cookie("ct0", "csrf", ".x.com")]), null);
});

test("Reddit cookie validation rejects anonymous tokens and cross-domain sessions", () => {
  assert.deepEqual(redditSignupCookies([
    cookie("reddit_session", "session", ".reddit.com"),
    cookie("token_v2", jwt("t2_new_account"), ".reddit.com"),
  ]), { reddit_session: "session", token_v2: jwt("t2_new_account") });
  assert.equal(redditSignupCookies([cookie("reddit_session", "session", ".reddit.com"), cookie("token_v2", jwt("loid"), ".reddit.com")]), null);
  assert.equal(redditSignupCookies([cookie("reddit_session", "session", "reddit.com.evil.invalid"), cookie("token_v2", jwt("t2_new_account"), ".reddit.com")]), null);
});
