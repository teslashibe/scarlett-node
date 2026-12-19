import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { chromium } from "playwright";
import { AccountSignup } from "../src/signup/signup.js";

const base = fs.mkdtempSync(path.join(os.tmpdir(), "native-browser-onboarding-"));
const launch = chromium.launchPersistentContext.bind(chromium);
const jwt = `header.${Buffer.from(JSON.stringify({ sub: "t2_fixture" })).toString("base64url")}.signature`;
let sequence = 0;

test.after(() => fs.rmSync(base, { recursive: true, force: true }));

function xPage() {
  return `<html><body><main>
    <input name="name"><input name="email" type="email">
    <select aria-label="Month"><option label="January" value="0"></option></select>
    <select aria-label="Day">${Array.from({length:28},(_,i)=>`<option label="${i+1}" value="${i+1}"></option>`).join("")}</select>
    <select aria-label="Year">${Array.from({length:18},(_,i)=>`<option label="${1985+i}" value="${1985+i}"></option>`).join("")}</select>
    <button onclick="review()">Next</button>
  </main><script>
    function review(){document.querySelector('main').innerHTML='<p>Review your details</p><button onclick="confirmDetails()">Next</button>'}
    function confirmDetails(){document.querySelector('main').innerHTML='<button onclick="createAccount()">Sign up</button>'}
    function createAccount(){document.querySelector('main').innerHTML='<p>Enter your confirmation code</p><input name="verfication_code"><button onclick="verifyCode()">Next</button>'}
    function verifyCode(){if(document.querySelector('input').value==='7K2P9Q')document.querySelector('main').innerHTML='<input name="password" type="password"><button onclick="finishSignup()">Next</button>'}
    async function finishSignup(){await window.finishX();document.querySelector('main').innerHTML='Done'}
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

async function fixture(t, platform, { xReload = false } = {}) {
  const observed = { closes: 0, launches: 0, navigations: [], solver: 0 };
  const dir = path.join(base, `${platform}-${sequence++}`);
  const openSession = async () => {
    observed.launches++;
    const context = await launch(dir, { headless: true });
    context.once("close", () => observed.closes++);
    let xLoads = 0;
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
      if (platform === "x") {
        xLoads++;
        body = xReload && xLoads === 1 ? "<html><body>Something went wrong</body></html>" : xPage();
      } else if (url.includes("/register")) body = redditPage();
      await route.fulfill({ contentType: "text/html", body });
    });
    const page = context.pages()[0];
    return { context, page, close: async () => context.close() };
  };
  const signup = new AccountSignup({
    openSession,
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
  });
  t.after(async () => {
    assert.equal(observed.closes, 1, "browser profile was not closed");
  });
  return { signup, observed };
}

for (const xReload of [false, true]) {
  test(`X native browser onboarding completes email verification and password${xReload ? " after one form reload" : ""}`, async t => {
    const { signup, observed } = await fixture(t, "x", { xReload });
    const result = await signup.signup("x", {}, "http://proxy.invalid:8080", "x-profile");
    assert.equal(result.ok, true);
    assert.equal(result.session.auth_token, "auth");
    assert.equal(result.session.ct0, "csrf");
    assert.equal(observed.launches, 1);
    if (xReload) assert.ok(observed.navigations.length >= 2);
  });
}

test("Reddit native browser onboarding uses the registration CAPTCHA hook and email verification", async t => {
  const { signup, observed } = await fixture(t, "reddit");
  const result = await signup.signup("reddit", {}, "socks5://proxy.invalid:1080", "reddit-profile");
  assert.equal(result.ok, true);
  assert.equal(result.session.reddit_session, "session");
  assert.equal(result.session.token_v2, jwt);
  assert.equal(observed.solver, 1);
  assert.equal(observed.launches, 1);
});
