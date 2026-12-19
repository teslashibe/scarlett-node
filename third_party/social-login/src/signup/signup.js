import { MailTmMailbox } from "../email/mailtm.js";
import { credentialSubmission, currentLoginBudget, loginSleep } from "../runtime/login-budget.js";
import { advanceSignupState, randomSignupDetails, redditSignupCookies, SIGNUP_SELECTORS, xSignupCookies } from "./state.js";

const NEXT = [/^next$/i, /^continue$/i];
const SIGN_UP = [/^sign up$/i, /^create account$/i, /^create my account$/i];
const VERIFY = [/^next$/i, /^verify$/i, /^confirm$/i, /^continue$/i, /^submit$/i];
const OTP_TEXT = /verification code|confirmation code|security code|enter the code|we sent|check your email/i;
const CAPTCHA_TEXT = /captcha|verify you are human|are you a robot/i;

function timeout(maximum) {
  return currentLoginBudget()?.timeout(maximum) ?? maximum;
}

async function field(page, selector, maximum = 20_000) {
  const deadline = Date.now() + timeout(maximum);
  for (;;) {
    currentLoginBudget()?.check();
    const locator = page.locator(selector).first();
    if (await locator.count().catch(() => 0) && await locator.isVisible().catch(() => false)) return locator;
    if (Date.now() >= deadline) return null;
    await loginSleep(Math.min(200, Math.max(1, deadline - Date.now())));
  }
}

async function type(locator, value) {
  await locator.click({ timeout: 8000 });
  if (typeof locator.pressSequentially === "function") {
    await locator.pressSequentially(String(value), { delay: 45 });
  } else {
    await locator.fill(String(value));
  }
}

async function button(page, patterns, { required = false, charge = false } = {}) {
  for (const pattern of patterns) {
    const locator = page.getByRole("button", { name: pattern }).first();
    if (await locator.count().catch(() => 0) && !await locator.isDisabled().catch(() => false)) {
      if (charge) credentialSubmission();
      await locator.click({ timeout: 10_000 });
      return true;
    }
  }
  if (required) {
    const submit = page.locator('button[type="submit"], input[type="submit"]').first();
    if (await submit.count().catch(() => 0)) {
      if (charge) credentialSubmission();
      await submit.click({ timeout: 10_000 });
      return true;
    }
    throw new Error("signup submit button not found");
  }
  return false;
}

async function cookies(context, platform) {
  const all = await context.cookies();
  return platform === "x" ? xSignupCookies(all) : redditSignupCookies(all);
}

async function success(page, context, platform) {
  const map = await cookies(context, platform);
  if (!map) return null;
  const userAgent = await page.evaluate(() => navigator.userAgent).catch(() => "");
  return {
    ok: true,
    finalUrl: page.url(),
    cookies: map,
    session: platform === "x"
      ? { auth_token: map.auth_token, ct0: map.ct0, user_agent: userAgent }
      : { reddit_session: map.reddit_session, token_v2: map.token_v2, loid: map.loid || null, user_agent: userAgent },
    hints: [],
  };
}

async function failure(page, platform, hint = "signup_failed") {
  return {
    ok: false,
    finalUrl: page.url(),
    cookies: {},
    session: {},
    hints: [hint],
    failureType: hint,
    retryable: hint === "captcha_required" || hint === "verification_timeout",
    captcha: hint === "captcha_required",
  };
}

async function selectDOB(page, details) {
  const selections = [["Month", details.month], ["Day", details.day], ["Year", details.year]];
  for (const [label, value] of selections) {
    const select = page.getByLabel(label, { exact: true }).first();
    if (await select.count().catch(() => 0)) {
      await select.selectOption(label === "Month" ? { label: value } : { value });
      continue;
    }
    return false;
  }
  return true;
}

async function injectCaptcha(page, token) {
  return page.evaluate((value) => {
    const elements = document.querySelectorAll('textarea[name="g-recaptcha-response"], #g-recaptcha-response, textarea.g-recaptcha-response, input[name="recaptcha_token"]');
    for (const element of elements) {
      element.value = value;
      element.dispatchEvent(new Event("input", { bubbles: true }));
      element.dispatchEvent(new Event("change", { bubbles: true }));
    }
    return elements.length > 0;
  }, token).catch(() => false);
}

export class AccountSignup {
  constructor({ openSession, mailFactory = MailTmMailbox.create, solveRedditCaptcha, clearPreloginCaptcha, applySolverCookies }) {
    this.openSession = openSession;
    this.mailFactory = mailFactory;
    this.solveRedditCaptcha = solveRedditCaptcha;
    this.clearPreloginCaptcha = clearPreloginCaptcha;
    this.applySolverCookies = applySolverCookies;
  }

  async signup(platform, input, proxyUrl, profileKey, signal) {
    if (!proxyUrl) throw new Error("sticky proxy is required for signup");
    const details = randomSignupDetails();
    const mailbox = await this.mailFactory({
      proxyUrl,
      signal: currentLoginBudget()?.signal || signal,
      sleep: loginSleep,
    });
    if (platform === "x") return this.#x({ details, mailbox, proxyUrl, profileKey });
    if (platform === "reddit") return this.#reddit({ details, mailbox, proxyUrl, profileKey });
    throw new Error("unsupported signup platform");
  }

  async #x({ details, mailbox, proxyUrl, profileKey }) {
    let state = advanceSignupState("start", "form");
    const session = await this.openSession({ proxyUrl, profileKey, stealth: true });
    const { context, page, close } = session;
    try {
      await page.goto("https://x.com/i/flow/signup", { waitUntil: "domcontentloaded", timeout: timeout(60_000) });
      await button(page, [/^accept all cookies$/i, /^accept all$/i]);
      await button(page, [/^use email instead$/i, /^sign up with email$/i, /^create account$/i]);
      let name;
      let email;
      let emailEntered = false;
      for (let load = 0; load < 2; load++) {
        name = await field(page, SIGNUP_SELECTORS.x.name, 1000);
        email = await field(page, SIGNUP_SELECTORS.x.email, 30_000);
        if (email) {
          if (!name && !emailEntered) {
            await type(email, mailbox.address);
            emailEntered = true;
            await button(page, NEXT, { required: true });
            name = await field(page, SIGNUP_SELECTORS.x.name, 30_000);
          }
          if (name) break;
          if (emailEntered) return failure(page, "x", "signup_form_unavailable");
        }
        if (load === 0) {
          await page.reload({ waitUntil: "domcontentloaded", timeout: timeout(30_000) }).catch(() => {});
          await button(page, [/^use email instead$/i, /^sign up with email$/i, /^create account$/i]);
        }
      }
      if (!name) return failure(page, "x", "signup_form_unavailable");
      await type(name, details.name);
      if (!emailEntered) {
        email = await field(page, SIGNUP_SELECTORS.x.email, 1000);
        if (!email) return failure(page, "x", "signup_form_unavailable");
        await type(email, mailbox.address);
      }
      if (!await selectDOB(page, details)) return failure(page, "x", "signup_form_unavailable");

      let created = false;
      for (let attempt = 0; attempt < 3 && !created; attempt++) {
        if (await button(page, SIGN_UP, { charge: true })) {
          created = true;
          state = advanceSignupState(state, "submitted");
          break;
        }
        if (!await button(page, NEXT)) break;
        await loginSleep(700);
        if (await field(page, SIGNUP_SELECTORS.x.otp, 1)) break;
      }
      if (!created && !await field(page, SIGNUP_SELECTORS.x.otp, 1)) {
        if (!await button(page, SIGN_UP, { required: true, charge: true })) return failure(page, "x");
        created = true;
        state = advanceSignupState(state, "submitted");
      }

      let password = await field(page, SIGNUP_SELECTORS.x.password, 1500);
      if (!password) {
        const otp = await field(page, SIGNUP_SELECTORS.x.otp, 30_000);
        if (otp || state === "verification") {
          const verification = await mailbox.waitForVerification("x", { timeoutMs: timeout(90_000) });
          if (verification.url) {
            await page.goto(verification.url, { waitUntil: "domcontentloaded", timeout: timeout(60_000) });
          } else {
            const codeField = await field(page, SIGNUP_SELECTORS.x.otp, 5000);
            if (!codeField) return failure(page, "x", "verification_failed");
            await type(codeField, verification.code);
            await button(page, VERIFY, { required: true, charge: true });
            state = advanceSignupState(state, "submitted");
          }
        }
        password = await field(page, SIGNUP_SELECTORS.x.password, 30_000);
      }
      if (password) {
        await type(password, details.password);
        await button(page, NEXT, { required: true, charge: true });
        state = advanceSignupState(state, "submitted");
      }

      const deadline = Date.now() + timeout(45_000);
      for (;;) {
        const result = await success(page, context, "x");
        if (result) return result;
        if (Date.now() >= deadline) break;
        await button(page, [/^skip for now$/i, /^skip$/i, /^not now$/i]);
        await loginSleep(500);
      }
      return failure(page, "x");
    } finally {
      await close("x_signup_complete");
    }
  }

  async #reddit({ details, mailbox, proxyUrl, profileKey }) {
    let state = advanceSignupState("start", "form");
    const session = await this.openSession({ proxyUrl, profileKey, stealth: false });
    const { context, page, close } = session;
    let captchaSolved = false;
    const solveCaptcha = async () => {
      if (captchaSolved || !this.solveRedditCaptcha) return false;
      captchaSolved = true;
      state = advanceSignupState(state, "captcha");
      const solved = await this.solveRedditCaptcha({ websiteURL: "https://www.reddit.com/register", pageAction: "register" });
      await this.applySolverCookies?.(context, solved.cookies);
      await injectCaptcha(page, solved.token);
      state = advanceSignupState(state, "solved");
      return true;
    };
    try {
      // Warm the persistent profile on Reddit's home page before registration.
      await page.goto("https://www.reddit.com/", { waitUntil: "domcontentloaded", timeout: timeout(60_000) }).catch(() => {});
      await loginSleep(5000);
      await page.goto("https://www.reddit.com/register/", { waitUntil: "domcontentloaded", timeout: timeout(60_000) });
      let email = await field(page, SIGNUP_SELECTORS.reddit.email, 15000);
      if (!email && this.clearPreloginCaptcha) {
        try {
          await this.clearPreloginCaptcha(context, page, proxyUrl);
          if (/[?&]captcha=1\b/.test(page.url())) return failure(page, "reddit", "captcha_required");
        } catch (error) {
          if (error?.code) throw error;
          return failure(page, "reddit", "captcha_required");
        }
        email = await field(page, SIGNUP_SELECTORS.reddit.email, 45_000);
      }
      if (!email) return failure(page, "reddit", "signup_form_unavailable");
      await type(email, mailbox.address);
      await button(page, NEXT, { required: true });
      const username = await field(page, SIGNUP_SELECTORS.reddit.username, 30_000);
      const password = await field(page, SIGNUP_SELECTORS.reddit.password, 1000);
      if (!username || !password) return failure(page, "reddit", "signup_form_unavailable");
      await type(username, details.username);
      await type(password, details.password);
      await solveCaptcha();
      await button(page, SIGN_UP, { required: true, charge: true });
      state = advanceSignupState(state, "submitted");

      const deadline = Date.now() + timeout(60_000);
      for (;;) {
        const result = await success(page, context, "reddit");
        if (result) return result;
        const otp = await field(page, SIGNUP_SELECTORS.reddit.otp, 1);
        if (otp) {
          const verification = await mailbox.waitForVerification("reddit", { timeoutMs: timeout(90_000) });
          if (verification.url) await page.goto(verification.url, { waitUntil: "domcontentloaded", timeout: timeout(60_000) });
          else {
            await type(otp, verification.code);
            await button(page, VERIFY, { required: true, charge: true });
          }
        }
        const body = await page.locator("body").innerText().catch(() => "");
        if (CAPTCHA_TEXT.test(body) && await solveCaptcha()) {
          await button(page, SIGN_UP, { charge: true });
        }
        if (Date.now() >= deadline) {
          return failure(page, "reddit", CAPTCHA_TEXT.test(body) ? "captcha_required" : OTP_TEXT.test(body) ? "verification_timeout" : "signup_failed");
        }
        await loginSleep(750);
      }
    } finally {
      await close("reddit_signup_complete");
    }
  }
}
