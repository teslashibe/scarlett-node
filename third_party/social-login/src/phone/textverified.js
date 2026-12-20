import { loginSleep } from "../runtime/login-budget.js";

const FREE_URL = "https://app.textverified.com/free";
const LOGIN_URL = "https://app.textverified.com/login";

function formattedNumber(value) {
  const digits = String(value || "").replace(/\D/g, "");
  if (digits.length !== 10) throw new Error("a 10-digit TextVerified phone number is required");
  return `+1 (${digits.slice(0, 3)}) ${digits.slice(3, 6)}-${digits.slice(6)}`;
}

export class TextVerifiedPhone {
  constructor({ context, phoneNumber, email, password }) {
    this.context = context;
    this.phoneNumber = String(phoneNumber || "").replace(/\D/g, "");
    this.email = email;
    this.password = password;
    this.page = null;
  }

  async #login() {
    const body = await this.page.locator("body").innerText().catch(() => "");
    if (!/sign in/i.test(body) || /sign out/i.test(body)) return;
    await this.page.goto(LOGIN_URL, { waitUntil: "domcontentloaded" });
    await this.page.getByRole("textbox", { name: /email address/i }).fill(this.email);
    await this.page.getByRole("button", { name: /^next$/i }).click();
    await this.page.getByRole("textbox", { name: /password/i }).fill(this.password);
    await this.page.getByRole("button", { name: /login with password/i }).click();
    await this.page.goto(FREE_URL, { waitUntil: "domcontentloaded" });
  }

  async #openMessages() {
    if (!this.page) this.page = await this.context.newPage();
    await this.page.goto(FREE_URL, { waitUntil: "domcontentloaded" });
    await this.#login();
    const heading = this.page.getByRole("heading", { name: formattedNumber(this.phoneNumber), exact: true }).first();
    const button = heading.locator("xpath=following-sibling::button").first();
    await button.click({ timeout: 20_000 });
  }

  async waitForVerification(platform, { timeoutMs = 90_000 } = {}) {
    if (platform !== "x") throw new Error("TextVerified only supports X signup");
    await this.#openMessages();
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const body = await this.page.locator("body").innerText().catch(() => "");
      const match = body.match(/X login code:\s*(\d{6})\b/i);
      if (match) return { code: match[1] };
      if (Date.now() >= deadline) throw new Error("x verification SMS timed out");
      const refresh = this.page.getByRole("button", { name: /refresh sms/i }).first();
      if (await refresh.count().catch(() => 0)) await refresh.click().catch(() => {});
      await loginSleep(1500);
    }
  }
}

export function createTextVerifiedPhone({ context, input = {} }) {
  const phoneNumber = input.phoneNumber || process.env.TEXTVERIFIED_PHONE_NUMBER || "";
  const email = String(process.env.TEXTVERIFIED_EMAIL || "");
  const password = String(process.env.TEXTVERIFIED_PASSWORD || "");
  if (!phoneNumber || !email || !password) throw new Error("TextVerified phone number, email and password are required for X signup");
  return new TextVerifiedPhone({ context, phoneNumber, email, password });
}
