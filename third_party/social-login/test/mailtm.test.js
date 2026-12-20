import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";
import { extractVerification, MailTmMailbox } from "../src/email/mailtm.js";

const fixture = (name) => JSON.parse(fs.readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8"));
const response = (body, status = 200) => ({ ok: status >= 200 && status < 300, status, text: async () => JSON.stringify(body) });

test("X OTP and confirmation links are extracted only from matching senders", () => {
  assert.deepEqual(extractVerification(fixture("x-otp-email.json"), "x"), { code: "7K2P9Q", url: "" });
  assert.deepEqual(extractVerification(fixture("x-confirmation-email.json"), "x"), { code: "", url: "https://x.com/i/flow/signup?confirmation_token=abc123" });
  assert.equal(extractVerification({ ...fixture("x-otp-email.json"), from: { address: "attacker@example.org" } }, "x"), null);
  assert.equal(extractVerification(fixture("x-otp-email.json"), "reddit"), null);
});

test("Reddit OTP extraction ignores arbitrary digits and foreign senders", () => {
  assert.deepEqual(extractVerification(fixture("reddit-otp-email.json"), "reddit"), { code: "482901", url: "" });
  assert.equal(extractVerification({ ...fixture("reddit-otp-email.json"), text: "Your order 482901 has shipped" }, "reddit"), null);
  assert.equal(extractVerification({ ...fixture("reddit-otp-email.json"), from: { address: "reddit@example.org" } }, "reddit"), null);
});

test("mail.tm account creation uses the active domain, short username and caller proxy, then polls full messages", async () => {
  const calls = [];
  let polls = 0;
  const message = fixture("x-otp-email.json");
  const fetchImpl = async (url, options) => {
    calls.push({ url, options });
    assert.equal(options.proxy, "socks5://user:pass@proxy.invalid:1080");
    if (url.endsWith("/domains")) return response({ "hydra:member": [{ domain: "inactive.invalid", isActive: false }, { domain: "euploading.com", isActive: true }] });
    if (url.endsWith("/accounts")) {
      const body = JSON.parse(options.body);
      assert.ok(body.address.endsWith("@euploading.com"));
      assert.ok(body.address.split("@")[0].length <= 16);
      return response({ id: "account" }, 201);
    }
    if (url.endsWith("/token")) return response({ token: "private-token" });
    if (url.endsWith("/messages")) {
      assert.equal(options.headers.authorization, "Bearer private-token");
      polls++;
      return response({ "hydra:member": polls === 1 ? [] : [{ id: "x-message", from: message.from, subject: message.subject, createdAt: new Date().toISOString() }] });
    }
    if (url.endsWith("/messages/x-message")) return response(message);
    throw new Error(`unexpected URL ${url}`);
  };
  const mailbox = await MailTmMailbox.create({ proxyUrl: "socks5://user:pass@proxy.invalid:1080", fetchImpl, sleep: async () => {} });
  assert.deepEqual(await mailbox.waitForVerification("x"), { code: "7K2P9Q", url: "" });
  assert.equal(polls, 2);
  assert.equal(calls.filter(call => call.url.endsWith("/accounts")).length, 1);
});
