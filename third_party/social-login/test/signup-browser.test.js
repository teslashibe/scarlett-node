import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { chromium } from "playwright";
import { AccountSignup } from "../src/signup/signup.js";
import { TextVerifiedPhone } from "../src/phone/textverified.js";
import { signupProxyURL } from "../src/proxy/parse.js";

const base = fs.mkdtempSync(path.join(os.tmpdir(), "native-browser-onboarding-"));
const launch = chromium.launchPersistentContext.bind(chromium);
const jwt = `header.${Buffer.from(JSON.stringify({ sub: "t2_fixture" })).toString("base64url")}.signature`;
let sequence = 0;

test.after(() => fs.rmSync(base, { recursive: true, force: true }));

function xPage({ delayed = false } = {}) {
  return `<html><body><main id="root"></main><script>
    function root(){return document.getElementById('root')}
    function showHome(){root().innerHTML='<button onclick="showPhone()">Continue with phone</button>'}
    function showPhone(){root().innerHTML='<input name="phone" type="tel"><button onclick="showOTP()">Continue</button>'}
    function showOTP(){root().innerHTML='<input name="code"><button onclick="showIdentity()">Create a new account</button>'}
    function showIdentity(){root().innerHTML='<form onsubmit="showInterests(event)"><input name="name"><input name="username"><input name="password" type="password"><button>Continue</button></form>'}
    function showInterests(event){event.preventDefault();root().innerHTML='<button>Technology</button><button>Science</button><button>Business & Finance</button><button onclick="showFollows()">Continue</button>'}
    function showFollows(){root().innerHTML='<button onclick="showFollowsTwo()">Continue</button>'}
    function showFollowsTwo(){root().innerHTML='<button onclick="finishSignup()">Continue</button>'}
    async function finishSignup(){await window.finishX();root().innerHTML='Done'}
    ${delayed ? "setTimeout(showHome, 700)" : "showHome()"}
  </script></body></html>`;
}

function redditPage(emailOnly = true) {
  return `<html><body><main>
    ${emailOnly ? '<input id="register-email" type="email"><button onclick="showIdentity()">Continue</button>' : '<input id="register-username"><input id="register-password" type="password"><textarea name="g-recaptcha-response"></textarea><button onclick="submitRegistration()">Sign up</button>'}
  </main><script>
    function showIdentity(){document.querySelector('main').innerHTML='<input id="register-username"><input id="register-password" type="password"><textarea name="g-recaptcha-response"></textarea><button onclick="submitRegistration()">Sign up</button>'}
    function submitRegistration(){document.querySelector('main').innerHTML='<p>Enter your verification code</p><input name="otp"><button onclick="verifyEmail()">Verify</button>'}
    async function verifyEmail(){if(document.querySelector('input').value==='482901'){await window.finishReddit();document.querySelector('main').innerHTML='Done'}}
  </script></body></html>`;
}

async function fixture(t, platform, { delayed = false } = {}) {
  const observed = { closes: 0, launches: 0, navigations: [], solver: 0, prewarm: [], sessions: [] };
  const dir = path.join(base, `${platform}-${sequence++}`);
  const openSession = async (options = {}) => {
    observed.launches++;
    observed.sessions.push(options);
    const context = await launch(dir, { headless: true });
    context.once("close", () => observed.closes++);
    await context.exposeFunction("finishX", () => context.addCookies([
      { name: "auth_token", value: "auth", domain: ".x.com", path: "/", secure: true },
      { name: "ct0", value: "csrf", domain: ".x.com", path: "/", secure: true },
    ]));
    await context.exposeFunction("finishReddit", () => context.addCookies([
      { name: "reddit_session", value: "session", domain: ".reddit.com", path: "/", secure: true },
      { name: "token_v2", value: jwt, domain: ".reddit.com", path: "/", secure: true },
    ]));
    await context.route("**/*", async route => {
      const url = route.request().url();
      if (route.request().isNavigationRequest()) observed.navigations.push(url);
      let body = "<html><body>Home</body></html>";
      if (url === "https://api.ipify.org/") body = "<html><body>192.0.2.1</body></html>";
      else if (platform === "x") body = xPage({ delayed });
      else if (url.includes("/register")) body = redditPage();
      await route.fulfill({ contentType: "text/html", body });
    });
    const page = context.pages()[0];
    return { context, page, close: async () => context.close() };
  };
  const signup = new AccountSignup({
    openSession,
    phoneFactory: async () => ({
      phoneNumber: "7402160620",
      waitForVerification: async requested => ({ code: requested === "x" ? "7K2P9Q" : "482901" }),
    }),
    mailFactory: async () => ({
      address: `fixture@euploading.com`,
      waitForVerification: async requested => ({ code: requested === "x" ? "7K2P9Q" : "482901", url: "" }),
    }),
    solveRedditCaptcha: async ({ pageAction }) => {
      assert.equal(pageAction, "register");
      observed.solver++;
      return { token: "captcha-token", cookies: null };
    },
    applySolverCookies: async () => {},
    prewarmX: async ({ proxyUrl, profileKey }) => { observed.prewarm.push({ proxyUrl, profileKey }); },
  });
  t.after(async () => {
    assert.equal(observed.closes, 1, "browser profile was not closed");
  });
  return { signup, observed };
}

test("X signup prewarms and reuses one stable global sticky exit and waits for the async shell", async t => {
  const { signup, observed } = await fixture(t, "x", { delayed: true });
  const proxy = "http://user-rotate:pass@p.webshare.io:80";
  const result = await signup.signup("x", { phoneNumber: "7402160620" }, proxy, "x-profile");
  assert.equal(result.ok, true);
  assert.equal(result.session.auth_token, "auth");
  assert.equal(result.session.ct0, "csrf");
  assert.equal(result.signup_egress_ip, "192.0.2.1");
  assert.ok(observed.navigations.includes("https://api.ipify.org/"));
  assert.equal(observed.launches, 1);
  assert.equal(observed.prewarm.length, 1);
  assert.equal(observed.prewarm[0].profileKey, "x-profile");
  assert.equal(observed.prewarm[0].proxyUrl, observed.sessions[0].proxyUrl);
  assert.match(observed.prewarm[0].proxyUrl, /^http:\/\/user-\d{6}:pass@p\.webshare\.io\/$/);
  assert.equal(signupProxyURL(proxy, "x-profile"), signupProxyURL(proxy, "x-profile"));
  assert.notEqual(signupProxyURL(proxy, "x-profile"), signupProxyURL(proxy, "other-profile"));
  assert.equal(signupProxyURL("http://user-us-1234:pass@p.webshare.io:80", "x-profile"), "http://user-us-1234:pass@p.webshare.io/");
});

test("Reddit native browser onboarding uses the registration CAPTCHA hook and email verification", async t => {
  const { signup, observed } = await fixture(t, "reddit");
  const result = await signup.signup("reddit", {}, "socks5://proxy.invalid:1080", "reddit-profile");
  assert.equal(result.ok, true);
  assert.equal(result.session.reddit_session, "session");
  assert.equal(result.session.token_v2, jwt);
  assert.equal(observed.solver, 1);
  assert.equal(observed.launches, 1);
});

test("TextVerified provider logs in and reads the X SMS code", async t => {
  const context = await launch(path.join(base, `textverified-${sequence++}`), { headless: true });
  t.after(async () => context.close());
  let authenticated = false;
  await context.exposeFunction("loginTextVerified", () => { authenticated = true; });
  await context.route("https://app.textverified.com/**", async route => {
    const url = route.request().url();
    let body = `<html><body>${authenticated ? '<h2>+1 (740) 216-0620</h2><button onclick="messages()">Messages</button>' : '<a href="/login">Sign in</a>'}</body></html>`;
    if (url.includes("/login")) body = `<html><body><script>
      function password(){document.body.innerHTML='<input aria-label="Password" type="password"><button onclick="login()">Login with Password</button>'}
      async function login(){await window.loginTextVerified();document.body.innerHTML='Logged in'}
    </script><input aria-label="Email address"><button onclick="password()">Next</button></body></html>`;
    await route.fulfill({ contentType: "text/html", body: `${body}<script>function messages(){document.body.innerHTML='X login code: 123456'}</script>` });
  });
  const phone = new TextVerifiedPhone({ context, phoneNumber: "7402160620", email: "fixture@euploading.com", password: "secret" });
  const result = await phone.waitForVerification("x");
  assert.equal(result.code, "123456");
});
