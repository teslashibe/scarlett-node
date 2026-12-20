import crypto from "node:crypto";
import { ServiceError } from "../http/errors.js";

// A Webshare rotating username gives a new exit on every connection, which
// breaks multi-step signup risk checks. For one profile, replace -rotate with
// a numeric sticky session ID so prewarm and signup share one global exit.
export function signupProxyURL(rawProxy, profileKey) {
  const url = new URL(rawProxy);
  const username = decodeURIComponent(url.username || "");
  if (url.hostname !== "p.webshare.io" || !/-rotate$/i.test(username)) return url.href;
  const digest = crypto.createHash("sha256").update(`x-signup\0${profileKey}`).digest();
  const sessionID = 100000 + (digest.readUInt32BE(0) % 900000);
  url.username = username.replace(/-rotate$/i, `-${sessionID}`);
  return url.href;
}

export function parseProxyURL(raw) {
  if (!raw) return undefined;
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new ServiceError("invalid_proxy", "proxy_url is invalid", 400);
  }
  if (!["http:", "https:", "socks5:"].includes(url.protocol)) {
    throw new ServiceError("invalid_proxy", "proxy_url scheme is unsupported", 400);
  }
  if (!url.hostname) throw new ServiceError("invalid_proxy", "proxy_url host is required", 400);
  if (url.pathname !== "/" || url.search || url.hash) {
    throw new ServiceError("invalid_proxy", "proxy_url must not contain a path, query, or fragment", 400);
  }
  const defaultPort = url.protocol === "https:" ? "443" : url.protocol === "socks5:" ? "1080" : "80";
  return {
    url: url.href,
    server: `${url.protocol}//${url.hostname}:${url.port || defaultPort}`,
    username: decodeURIComponent(url.username),
    password: decodeURIComponent(url.password),
  };
}
