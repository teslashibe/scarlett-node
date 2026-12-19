import crypto from "node:crypto";

export const SIGNUP_SELECTORS = Object.freeze({
  x: Object.freeze({
    name: 'input[name="name"], input[autocomplete="name"]',
    email: 'input[name="email"], input[type="email"], input[autocomplete="email"], input[name="username_or_email"], input[name="text"]',
    password: 'input[name="password"], input[type="password"]',
    otp: 'input[name="code"], input[name="text"], input[name="verfication_code"], input[name="verification_code"], input[autocomplete="one-time-code"], input[inputmode="numeric"]',
  }),
  reddit: Object.freeze({
    email: 'input[name="email"], input#register-email, input[type="email"]',
    username: 'input[name="username"], input#register-username, input[autocomplete="username"]',
    password: 'input[name="password"], input#register-password, input[type="password"]',
    otp: 'input[name="otp"], input[name="code"], input[name="verificationCode"], input[autocomplete="one-time-code"], input[inputmode="numeric"]',
  }),
});

export function randomSignupDetails() {
  return {
    name: `Scarlett ${crypto.randomBytes(3).toString("hex")}`,
    username: `sn${crypto.randomBytes(7).toString("hex")}`,
    password: `Sm!${crypto.randomBytes(20).toString("base64url")}`,
    month: "January",
    day: String(1 + crypto.randomInt(28)),
    year: String(1985 + crypto.randomInt(18)),
  };
}

function jwtSub(token) {
  try {
    const encoded = String(token || "").split(".")[1];
    if (!encoded) return "";
    return JSON.parse(Buffer.from(encoded, "base64url").toString("utf8")).sub || "";
  } catch {
    return "";
  }
}

function cookieDomain(cookie, domain) {
  const value = String(cookie?.domain || "").replace(/^\./, "");
  return value === domain || value.endsWith(`.${domain}`);
}

export function xSignupCookies(cookies) {
  const map = {};
  for (const cookie of cookies || []) {
    if ((cookieDomain(cookie, "x.com") || cookieDomain(cookie, "twitter.com")) && ["auth_token", "ct0"].includes(cookie.name)) {
      map[cookie.name] = cookie.value;
    }
  }
  return map.auth_token && map.ct0 ? map : null;
}

export function redditSignupCookies(cookies) {
  const map = {};
  for (const cookie of cookies || []) {
    if (cookieDomain(cookie, "reddit.com") && ["reddit_session", "token_v2", "loid", "csrf_token"].includes(cookie.name)) {
      map[cookie.name] = cookie.value;
    }
  }
  const sub = jwtSub(map.token_v2);
  return map.reddit_session && sub && sub !== "loid" ? map : null;
}

export function advanceSignupState(current, event) {
  const transitions = {
    start: { form: "identity", identity: "identity" },
    identity: { submitted: "verification", captcha: "captcha" },
    verification: { submitted: "password", verified: "complete", captcha: "captcha" },
    password: { submitted: "finishing", verified: "complete", captcha: "captcha" },
    captcha: { solved: "finishing", verified: "complete" },
    finishing: { submitted: "finishing", verified: "complete", captcha: "captcha", verification: "verification" },
    complete: {},
  };
  const next = transitions[current]?.[event];
  if (!next) throw new Error(`invalid signup transition: ${current} + ${event}`);
  return next;
}
