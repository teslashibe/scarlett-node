import crypto from "node:crypto";
import { proxyFetch } from "./proxy-fetch.js";

const API = "https://api.mail.tm";
const X_SENDER = /(?:^|[@.])(?:x|twitter)\.com$/i;
const REDDIT_SENDER = /(?:^|[@.])reddit\.com$/i;
const X_SUBJECT = /(?:confirmation|verification|confirm|verify|code)/i;
const REDDIT_SUBJECT = /(?:confirmation|verification|confirm|verify|code|email)/i;

function messageText(message) {
  return [
    message?.subject,
    message?.intro,
    message?.text,
    ...(Array.isArray(message?.html) ? message.html : [message?.html]),
  ].filter((value) => typeof value === "string").join("\n");
}

function senderAddress(message) {
  const from = message?.from;
  return String(from?.address || from?.email || (typeof from === "string" ? from : "") || "");
}

function messageTime(message) {
  const parsed = Date.parse(message?.createdAt || message?.created_at || "");
  return Number.isFinite(parsed) ? parsed : 0;
}

export function extractVerification(message, platform) {
  const sender = senderAddress(message);
  const subject = String(message?.subject || "");
  if (platform === "x" ? !X_SENDER.test(sender) || !X_SUBJECT.test(subject)
    : platform === "reddit" ? !REDDIT_SENDER.test(sender) || !REDDIT_SUBJECT.test(subject)
      : true) return null;
  const text = messageText(message).replace(/[\u200b-\u200d\ufeff]/g, "");
  const html = text.replace(/<[^>]+>/g, " ").replace(/&(?:nbsp|#32);/gi, " ").replace(/&amp;/gi, "&");
  const codePatterns = platform === "x" ? [
    /(?:confirmation|verification)\s+code\s+(?:is\s+)?[:\s]*([A-Z0-9]{6,8})\b/i,
    /\bcode\b[^A-Z0-9]{0,20}\b([0-9]{6})\b/i,
  ] : [
    /(?:verification|confirmation|security)\s+code\s*(?:is)?\s*[:\s]*([0-9]{6})\b/i,
    /\b([0-9]{6})\b\s*(?:is your|is the)\s*(?:Reddit\s*)?(?:verification|confirmation)?\s*code/i,
  ];
  for (const pattern of codePatterns) {
    const match = html.match(pattern);
    if (match) return { code: match[1], url: "" };
  }
  const urls = text.match(/https?:\/\/[^\s<>"']+/gi) || [];
  for (const raw of urls) {
    try {
      const url = new URL(raw.replace(/[.),;!?]+$/, ""));
      const host = url.hostname.toLowerCase();
      const validHost = platform === "x"
        ? host === "x.com" || host.endsWith(".x.com") || host === "twitter.com" || host.endsWith(".twitter.com")
        : host === "reddit.com" || host.endsWith(".reddit.com");
      if (validHost && /confirm|verify|verification|signup|account/i.test(url.href)) {
        return { code: "", url: url.href };
      }
    } catch {}
  }
  return null;
}

function members(body) {
  if (Array.isArray(body)) return body;
  return body?.["hydra:member"] || body?.messages || body?.items || [];
}

export class MailTmMailbox {
  static async create({ proxyUrl, fetchImpl = proxyFetch, signal, sleep = (ms) => new Promise(resolve => setTimeout(resolve, ms)) }) {
    if (!proxyUrl) throw new Error("a sticky proxy is required for mail.tm");
    const client = new MailTmMailbox({ proxyUrl, fetchImpl, signal, sleep });
    await client.#createAccount();
    return client;
  }

  constructor({ proxyUrl, fetchImpl, signal, sleep }) {
    this.proxyUrl = proxyUrl;
    this.fetchImpl = fetchImpl;
    this.signal = signal;
    this.sleep = sleep;
    this.address = "";
    this.password = `Sm!${crypto.randomBytes(18).toString("base64url")}`;
    this.token = "";
    this.seen = new Set();
    this.startedAt = Date.now();
  }

  async #request(path, { method = "GET", body, auth = false } = {}) {
    const response = await this.fetchImpl(`${API}${path}`, {
      proxy: this.proxyUrl,
      method,
      headers: {
        accept: "application/ld+json, application/json",
        ...(body ? { "content-type": "application/json", "content-length": Buffer.byteLength(JSON.stringify(body)) } : {}),
        ...(auth ? { authorization: `Bearer ${this.token}` } : {}),
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
      signal: this.signal,
    });
    const raw = await response.text();
    let data = {};
    try { data = raw ? JSON.parse(raw) : {}; } catch {}
    if (!response.ok) throw new Error(`mail.tm request failed (${response.status})`);
    return data;
  }

  async #createAccount() {
    const domains = members(await this.#request("/domains"));
    const domain = domains.find((entry) => entry?.isActive !== false && entry?.domain)?.domain;
    if (!domain) throw new Error("mail.tm has no active domain");
    const username = `s${crypto.randomBytes(8).toString("hex").slice(0, 15)}`;
    this.address = `${username}@${domain}`;
    await this.#request("/accounts", { method: "POST", body: { address: this.address, password: this.password } });
    const token = await this.#request("/token", { method: "POST", body: { address: this.address, password: this.password } });
    if (!token?.token) throw new Error("mail.tm did not return a token");
    this.token = token.token;
  }

  async waitForVerification(platform, { timeoutMs = 90_000 } = {}) {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      if (this.signal?.aborted) throw this.signal.reason || new Error("mailbox polling cancelled");
      const list = members(await this.#request("/messages", { auth: true }));
      list.sort((a, b) => messageTime(b) - messageTime(a));
      for (const summary of list) {
        const id = String(summary?.id || "");
        if (id && this.seen.has(id)) continue;
        if (messageTime(summary) && messageTime(summary) + 1000 < this.startedAt) continue;
        let message = summary;
        if (!messageText(summary).replace(summary?.subject || "", "").trim() && id) {
          message = await this.#request(`/messages/${encodeURIComponent(id)}`, { auth: true });
        }
        const verification = extractVerification(message, platform);
        if (verification) return verification;
        if (id) this.seen.add(id);
      }
      if (Date.now() >= deadline) throw new Error(`${platform} verification email timed out`);
      await this.sleep(Math.min(1500, Math.max(1, deadline - Date.now())));
    }
  }
}
