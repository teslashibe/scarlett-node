import net from "node:net";
import tls from "node:tls";
import { startCDPProxyBridge } from "./bridge.js";

const IANA_TZ_RE = /^[A-Za-z_]+\/[A-Za-z0-9_+-]+(?:\/[A-Za-z0-9_+-]+)?$/;
const MAX_TZ_CACHE = 256;
const tzCache = new Map();

function tzCacheKey(rawProxyUrl) {
  try {
    const u = new URL(rawProxyUrl);
    return `${u.protocol}//${u.username}@${u.host}`;
  } catch {
    return "";
  }
}

function fallbackTimezone(rawProxyUrl) {
  try {
    const u = new URL(rawProxyUrl);
    if (/-us-/i.test(decodeURIComponent(u.username || ""))) return "America/New_York";
  } catch {}
  return "";
}

function isSyntheticProxyHost(rawProxyUrl) {
  try {
    const host = new URL(rawProxyUrl).hostname.toLowerCase();
    return host === "localhost" || host === "127.0.0.1" || host === "::1" || host.endsWith(".example") || host.endsWith(".invalid");
  } catch {
    return true;
  }
}

function probeIpinfoTimezone(bridgeUrl, timeoutMs = 2500) {
  return new Promise((resolve) => {
    let settled = false;
    let tcp;
    let tlsSock;
    const done = (tz) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { tlsSock?.destroy(); } catch {}
      try { tcp?.destroy(); } catch {}
      resolve(tz);
    };
    const timer = setTimeout(() => done(""), timeoutMs);
    try {
      const bridge = new URL(bridgeUrl);
      tcp = net.connect({ host: bridge.hostname, port: Number(bridge.port) }, () => {
        tcp.write("CONNECT ipinfo.io:443 HTTP/1.1\r\nHost: ipinfo.io:443\r\n\r\n");
      });
      tcp.on("error", () => done(""));
      let headBuf = Buffer.alloc(0);
      const onConnectData = (chunk) => {
        headBuf = Buffer.concat([headBuf, chunk]);
        const end = headBuf.indexOf("\r\n\r\n");
        if (end < 0) {
          if (headBuf.length > 8192) done("");
          return;
        }
        tcp.off("data", onConnectData);
        const status = Number(headBuf.toString("utf8", 0, end).split("\r\n")[0].split(" ")[1]);
        if (status !== 200) {
          done("");
          return;
        }
        const extra = headBuf.subarray(end + 4);
        if (extra.length) tcp.unshift(extra);
        tlsSock = tls.connect({ socket: tcp, servername: "ipinfo.io" }, () => {
          tlsSock.write("GET /json HTTP/1.1\r\nHost: ipinfo.io\r\nUser-Agent: curl/8.0\r\nAccept: application/json\r\nConnection: close\r\n\r\n");
        });
        tlsSock.on("error", () => done(""));
        let bodyBuf = Buffer.alloc(0);
        tlsSock.on("data", (d) => {
          bodyBuf = Buffer.concat([bodyBuf, d]);
          if (bodyBuf.length > 65536) done("");
        });
        tlsSock.on("end", () => {
          try {
            const raw = bodyBuf.toString("utf8");
            const idx = raw.indexOf("\r\n\r\n");
            if (idx < 0) { done(""); return; }
            let body = raw.slice(idx + 4).trim();
            // Handle chunked transfer encoding if present.
            const firstBrace = body.indexOf("{");
            const lastBrace = body.lastIndexOf("}");
            if (firstBrace >= 0 && lastBrace > firstBrace) body = body.slice(firstBrace, lastBrace + 1);
            const parsed = JSON.parse(body);
            const tz = typeof parsed?.timezone === "string" ? parsed.timezone.trim() : "";
            done(IANA_TZ_RE.test(tz) ? tz : "");
          } catch {
            done("");
          }
        });
      };
      tcp.on("data", onConnectData);
    } catch {
      done("");
    }
  });
}

export async function resolveTimezoneForProxy(
  proxyUrl,
  { bridgeUrl = "", timeoutMs = 2500, startBridge = startCDPProxyBridge, probe = probeIpinfoTimezone } = {},
) {
  if (!proxyUrl) return "";
  if (process.env.SOCIAL_LOGIN_SKIP_TZ_PROBE === "1" || isSyntheticProxyHost(proxyUrl)) {
    return fallbackTimezone(proxyUrl);
  }
  const key = tzCacheKey(proxyUrl);
  if (key && tzCache.has(key)) return tzCache.get(key);

  let tempBridge = null;
  let detected = "";
  try {
    let activeBridgeUrl = bridgeUrl;
    if (!activeBridgeUrl) {
      tempBridge = await startBridge(proxyUrl);
      activeBridgeUrl = tempBridge?.url || "";
    }
    if (activeBridgeUrl) {
      const raw = await probe(activeBridgeUrl, timeoutMs);
      const trimmed = typeof raw === "string" ? raw.trim() : "";
      detected = IANA_TZ_RE.test(trimmed) ? trimmed : "";
    }
  } catch {
    detected = "";
  } finally {
    if (tempBridge) await tempBridge.close().catch(() => {});
  }

  const tz = detected || fallbackTimezone(proxyUrl);
  if (key && tz) {
    if (tzCache.size >= MAX_TZ_CACHE) tzCache.delete(tzCache.keys().next().value);
    tzCache.set(key, tz);
  }
  return tz;
}

export async function resolveProxyTimezone(bridgeUrl, rawProxyUrl, opts = {}) {
  if (!bridgeUrl || !rawProxyUrl) return "";
  return resolveTimezoneForProxy(rawProxyUrl, { ...opts, bridgeUrl });
}

export function clearTimezoneCache() {
  tzCache.clear();
}
