import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import { createSocketReader } from "../proxy/bridge.js";

const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

async function openSocket(proxy, signal) {
  const client = proxy.protocol === "https:" ? https : http;
  const socket = await new Promise((resolve, reject) => {
    const request = client.request({
      host: proxy.hostname,
      port: proxy.port || (proxy.protocol === "https:" ? 443 : 80),
      method: "CONNECT",
      path: "api.mail.tm:443",
      headers: {
        host: "api.mail.tm:443",
        ...(proxy.username ? { "proxy-authorization": `Basic ${Buffer.from(`${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`).toString("base64")}` } : {}),
      },
      agent: false,
    });
    request.once("connect", (response, socket) => {
      if (response.statusCode !== 200) {
        socket.destroy();
        reject(new Error(`proxy CONNECT failed (${response.statusCode})`));
      } else resolve(socket);
    });
    request.once("error", reject);
    request.end();
    signal?.addEventListener("abort", () => { request.destroy(); reject(signal.reason || new Error("request cancelled")); }, { once: true });
  });
  return socket;
}

async function openSocksSocket(proxy, signal) {
  const socket = net.connect({ host: proxy.hostname, port: Number(proxy.port || 1080) });
  await new Promise((resolve, reject) => {
    socket.once("connect", resolve);
    socket.once("error", reject);
    signal?.addEventListener("abort", () => { socket.destroy(); reject(signal.reason || new Error("request cancelled")); }, { once: true });
  });
  const reader = createSocketReader(socket, signal);
  const read = reader.read;
  try {
    const username = Buffer.from(decodeURIComponent(proxy.username || ""));
    const password = Buffer.from(decodeURIComponent(proxy.password || ""));
    socket.write(Buffer.from([5, username.length ? 2 : 1, 0, ...(username.length ? [2] : [])].slice(0, username.length ? 3 : 2)));
    const greeting = await read(2);
    if (greeting[0] !== 5) throw new Error("invalid SOCKS5 proxy response");
    if (greeting[1] === 2) {
      if (username.length > 255 || password.length > 255) throw new Error("SOCKS5 credentials are too long");
      socket.write(Buffer.concat([Buffer.from([1, username.length]), username, Buffer.from([password.length]), password]));
      const auth = await read(2);
      if (auth[1] !== 0) throw new Error("SOCKS5 proxy authentication failed");
    } else if (greeting[1] !== 0) throw new Error("SOCKS5 proxy requires unsupported authentication");
    const host = Buffer.from("api.mail.tm");
    socket.write(Buffer.concat([Buffer.from([5, 1, 0, 3, host.length]), host, Buffer.from([0x01, 0xbb])]));
    const header = await read(4);
    if (header[1] !== 0) throw new Error(`SOCKS5 connect failed (${header[1]})`);
    const remaining = header[3] === 1 ? 4 : header[3] === 4 ? 16 : (await read(1))[0];
    await read(remaining + 2);
    reader.finish();
    return socket;
  } catch (error) {
    reader.finish();
    socket.destroy();
    throw error;
  }
}

// mail.tm requires HTTPS. Establish the tunnel ourselves so the exact sticky
// HTTP/SOCKS5 proxy used by the browser also carries every mailbox request.
export async function proxyFetch(rawURL, { proxy: rawProxy, method = "GET", headers = {}, body, signal } = {}) {
  const url = new URL(rawURL);
  if (url.hostname !== "api.mail.tm" || url.protocol !== "https:") throw new Error("mail.tm endpoint is required");
  const proxy = new URL(rawProxy);
  let socket;
  try {
    socket = proxy.protocol === "socks5:" ? await openSocksSocket(proxy, signal) : await openSocket(proxy, signal);
    const secure = tls.connect({ socket, servername: "api.mail.tm" });
    await new Promise((resolve, reject) => {
      secure.once("secureConnect", resolve);
      secure.once("error", reject);
    });
    return await new Promise((resolve, reject) => {
      const request = https.request(url, {
        method,
        headers,
        agent: false,
        createConnection: () => secure,
      }, (response) => {
        const chunks = [];
        let bytes = 0;
        response.on("data", (chunk) => {
          bytes += chunk.length;
          if (bytes > MAX_RESPONSE_BYTES) {
            request.destroy(new Error("mail.tm response is too large"));
            return;
          }
          chunks.push(chunk);
        });
        response.once("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          resolve({
            ok: response.statusCode >= 200 && response.statusCode < 300,
            status: response.statusCode,
            headers: response.headers,
            text: async () => text,
            json: async () => JSON.parse(text),
          });
        });
        response.once("error", reject);
      });
      request.once("error", reject);
      signal?.addEventListener("abort", () => request.destroy(signal.reason || new Error("request cancelled")), { once: true });
      if (body) request.write(body);
      request.end();
    });
  } finally {
    socket?.destroy();
  }
}
