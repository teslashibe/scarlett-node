import http from "node:http";
import net from "node:net";
import tls from "node:tls";

function upstreamSocket(proxy) {
  return new Promise((resolve, reject) => {
    const options = { host: proxy.hostname, port: Number(proxy.port || (proxy.protocol === "https:" ? 443 : 80)) };
    const socket = proxy.protocol === "https:" ? tls.connect({ ...options, servername: proxy.hostname }) : net.connect(options);
    socket.once(proxy.protocol === "https:" ? "secureConnect" : "connect", () => resolve(socket));
    socket.once("error", reject);
  });
}

export function createSocketReader(socket, signal) {
  let data = Buffer.alloc(0);
  let pending = null;
  const onAbort = () => {
    if (pending) pending.reject(signal?.reason || new Error("request cancelled"));
    pending = null;
  };
  signal?.addEventListener("abort", onAbort, { once: true });
  const onData = chunk => {
    data = Buffer.concat([data, chunk]);
    if (!pending || data.length < pending.length) return;
    const { length, resolve } = pending;
    pending = null;
    const result = data.subarray(0, length);
    data = data.subarray(length);
    resolve(result);
  };
  socket.on("data", onData);
  return {
    read: length => {
      if (data.length >= length) {
        const result = data.subarray(0, length);
        data = data.subarray(length);
        return Promise.resolve(result);
      }
      return new Promise((resolve, reject) => { pending = { length, resolve, reject }; });
    },
    finish: () => {
      signal?.removeEventListener("abort", onAbort);
      socket.off("data", onData);
      if (data.length) socket.unshift(data);
      data = Buffer.alloc(0);
    },
  };
}

async function socksTunnel(proxy, target) {
  const destination = new URL(`http://${target}`);
  const socket = net.connect({ host: proxy.hostname, port: Number(proxy.port || 1080) });
  await new Promise((resolve, reject) => { socket.once("connect", resolve); socket.once("error", reject); });
  const reader = createSocketReader(socket);
  const read = reader.read;
  let established = false;
  try {
  const username = Buffer.from(decodeURIComponent(proxy.username || ""));
  const password = Buffer.from(decodeURIComponent(proxy.password || ""));
  socket.write(Buffer.from(username.length ? [5, 2, 0, 2] : [5, 1, 0]));
  const greeting = await read(2);
  if (greeting[0] !== 5) throw new Error("invalid SOCKS5 proxy response");
  if (greeting[1] === 2) {
    socket.write(Buffer.concat([Buffer.from([1, username.length]), username, Buffer.from([password.length]), password]));
    const auth = await read(2);
    if (auth[1] !== 0) throw new Error("SOCKS5 authentication failed");
  } else if (greeting[1] !== 0) throw new Error("unsupported SOCKS5 authentication");
  const host = Buffer.from(destination.hostname);
  const port = Number(destination.port || 80);
  socket.write(Buffer.concat([Buffer.from([5, 1, 0, 3, host.length]), host, Buffer.from([port >> 8, port & 255])]));
  const header = await read(4);
  if (header[1] !== 0) throw new Error(`SOCKS5 connect failed (${header[1]})`);
  const remaining = header[3] === 1 ? 4 : header[3] === 4 ? 16 : (await read(1))[0];
  await read(remaining + 2);
  reader.finish();
  established = true;
  return socket;
  } finally {
    if (!established) {
      reader.finish();
      socket.destroy();
    }
  }
}

async function tunnel(proxy, target) {
  if (proxy.protocol === "socks5:") return socksTunnel(proxy, target);
  if (!["http:", "https:"].includes(proxy.protocol)) throw new Error("unsupported CDP proxy scheme");
  const socket = await upstreamSocket(proxy);
  const authorization = proxy.username
    ? `Proxy-Authorization: Basic ${Buffer.from(`${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`).toString("base64")}\r\n`
    : "";
  socket.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n${authorization}\r\n`);
  await new Promise((resolve, reject) => {
    let header = Buffer.alloc(0);
    const onData = chunk => {
      header = Buffer.concat([header, chunk]);
      const end = header.indexOf("\r\n\r\n");
      if (end < 0) {
        if (header.length > 16_384) socket.destroy(new Error("proxy response headers are too large"));
        return;
      }
      socket.off("data", onData);
      const status = Number(header.toString("utf8", 0, end).split("\r\n")[0].split(" ")[1]);
      const extra = header.subarray(end + 4);
      if (status !== 200) {
        socket.destroy();
        reject(new Error(`proxy CONNECT failed (${status})`));
        return;
      }
      if (extra.length) socket.unshift(extra);
      resolve();
    };
    socket.on("data", onData);
    socket.once("error", reject);
  });
  return socket;
}

// Chrome's CDP launch flags do not carry proxy credentials. This loopback-only
// bridge keeps those credentials out of Chrome while preserving the caller's
// exact per-account network affinity for every tunneled request.
export async function startCDPProxyBridge(rawProxy) {
  const proxy = new URL(rawProxy);
  const sockets = new Set();
  const server = http.createServer((request, response) => {
    response.writeHead(405);
    response.end();
  });
  server.on("connect", async (request, client, head) => {
    sockets.add(client);
    client.once("close", () => sockets.delete(client));
    client.on("error", () => {});
    let upstream;
    try {
      upstream = await tunnel(proxy, request.url);
      sockets.add(upstream);
      upstream.once("close", () => sockets.delete(upstream));
      upstream.on("error", () => {});
      client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length) upstream.write(head);
      upstream.pipe(client);
      client.pipe(upstream);
    } catch {
      client.destroy();
      upstream?.destroy();
    }
  });
  await new Promise((resolve, reject) => server.once("error", reject).listen(0, "127.0.0.1", resolve));
  return {
    url: `http://127.0.0.1:${server.address().port}`,
    close: async () => {
      for (const socket of sockets) socket.destroy();
      sockets.clear();
      if (server.listening) await new Promise(resolve => server.close(resolve));
    },
  };
}
