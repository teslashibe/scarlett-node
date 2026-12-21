import { EventEmitter } from "node:events";
import { setTimeout as sleep } from "node:timers/promises";

export { resolveProxyTimezone, resolveTimezoneForProxy } from "../proxy/timezone.js";

export function parseSelectorSpec(selector) {
  let css = String(selector || "").trim();
  let requireVisible = false;
  let requireEnabled = false;
  if (/:visible\b/.test(css)) {
    requireVisible = true;
    css = css.replace(/:visible\b/g, "");
  }
  if (/:enabled\b/.test(css)) {
    requireEnabled = true;
    css = css.replace(/:enabled\b/g, "");
  }
  css = css.trim();
  return { css, requireVisible, requireEnabled };
}

function buildQueryExpression(steps, index) {
  return `(() => {
    const isVis = (el) => {
      if (!el || el.nodeType !== 1) return false;
      const r = el.getBoundingClientRect();
      if (r.width <= 0 || r.height <= 0) return false;
      const s = getComputedStyle(el);
      return s.display !== "none" && s.visibility !== "hidden";
    };
    const isEn = (el) => !el.disabled && el.getAttribute("aria-disabled") !== "true";
    const steps = ${JSON.stringify(steps)};
    let roots = [document];
    for (const step of steps) {
      const next = [];
      for (const root of roots) {
        if (!root || typeof root.querySelectorAll !== "function") continue;
        if (step.kind === "css") {
          let list = [];
          try { list = [...root.querySelectorAll(step.css)]; } catch { list = []; }
          for (const el of list) {
            if (step.requireVisible && !isVis(el)) continue;
            if (step.requireEnabled && !isEn(el)) continue;
            if (!next.includes(el)) next.push(el);
          }
        } else if (step.kind === "role") {
          const roleSel = step.role === "link"
            ? 'a[href], [role="link"]'
            : step.role === "button"
              ? 'button, input[type="submit"], input[type="button"], [role="button"]'
              : \`[role="\${step.role}"]\`;
          let list = [];
          try { list = [...root.querySelectorAll(roleSel)]; } catch { list = []; }
          const re = step.patternSource !== null ? new RegExp(step.patternSource, step.patternFlags || "") : null;
          for (const el of list) {
            const label = (el.getAttribute("aria-label") || el.innerText || el.textContent || el.getAttribute("value") || "").replace(/\\s+/g, " ").trim();
            if (re && !re.test(label)) continue;
            if (step.exactText !== null && label !== step.exactText) continue;
            if (!next.includes(el)) next.push(el);
          }
        }
      }
      roots = next;
    }
    const idx = ${JSON.stringify(index)};
    if (idx === null) return roots;
    return roots[idx] ? [roots[idx]] : [];
  })()`;
}

// Raw CDP client over Node's built-in WebSocket that NEVER calls Runtime.enable.
// DOM queries run inside Page.createIsolatedWorld so Castle's V8 stack-getter
// CDP detector never observes a debugger attachment in X's main world.
export async function connectRawCDPSession({ port, viewport = { width: 1280, height: 1024 } }) {
  const listRes = await fetch(`http://127.0.0.1:${port}/json/list`);
  if (!listRes.ok) throw new Error(`CDP target list failed (${listRes.status})`);
  let targets = await listRes.json();
  let target = Array.isArray(targets) ? targets.find(t => t.type === "page" && t.webSocketDebuggerUrl) : null;
  if (!target) {
    const newRes = await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: "PUT" }).catch(() => null);
    if (newRes?.ok) target = await newRes.json();
  }
  if (!target?.webSocketDebuggerUrl) throw new Error("CDP page target unavailable");

  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    const onOpen = () => { cleanup(); resolve(); };
    const onErr = (ev) => { cleanup(); reject(new Error(ev?.message || "CDP WebSocket connection failed")); };
    const cleanup = () => {
      ws.removeEventListener("open", onOpen);
      ws.removeEventListener("error", onErr);
    };
    ws.addEventListener("open", onOpen);
    ws.addEventListener("error", onErr);
  });

  const context = new EventEmitter();
  let closed = false;
  let nextId = 1;
  let currentUrl = String(target.url || "about:blank");
  let lastMouseX = 200;
  let lastMouseY = 200;
  const pending = new Map();
  const domContentWaiters = new Set();

  const rejectAll = (err) => {
    for (const [, p] of pending) p.reject(err);
    pending.clear();
  };

  ws.addEventListener("message", (ev) => {
    let msg;
    try { msg = JSON.parse(typeof ev.data === "string" ? ev.data : ev.data.toString()); } catch { return; }
    if (msg.id && pending.has(msg.id)) {
      const entry = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) entry.reject(new Error(msg.error.message || "CDP command failed"));
      else entry.resolve(msg.result);
      return;
    }
    if (msg.method === "Page.frameNavigated" && msg.params?.frame && !msg.params.frame.parentId) {
      currentUrl = String(msg.params.frame.url || currentUrl);
    } else if (msg.method === "Page.navigatedWithinDocument" && msg.params?.url) {
      currentUrl = String(msg.params.url);
    } else if (msg.method === "Page.domContentEventFired") {
      for (const resolve of domContentWaiters) resolve();
      domContentWaiters.clear();
    }
  });

  ws.addEventListener("close", () => {
    if (closed) return;
    closed = true;
    rejectAll(new Error("CDP WebSocket closed"));
    context.emit("close");
  });
  ws.addEventListener("error", () => {});

  const send = (method, params = {}) => {
    if (closed) return Promise.reject(new Error("CDP session closed"));
    const id = nextId++;
    ws.send(JSON.stringify({ id, method, params }));
    return new Promise((resolve, reject) => pending.set(id, { resolve, reject }));
  };

  // Page.enable ONLY — NEVER call Runtime.enable!
  await send("Page.enable");

  const evalIsolated = async (expression) => {
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const tree = await send("Page.getFrameTree");
        const frameId = tree?.frameTree?.frame?.id;
        if (!frameId) throw new Error("CDP main frame unavailable");
        const world = await send("Page.createIsolatedWorld", {
          frameId,
          worldName: "sl_iso",
          grantUniveralAccess: true,
        });
        const res = await send("Runtime.evaluate", {
          expression,
          contextId: world.executionContextId,
          returnByValue: true,
          awaitPromise: true,
        });
        if (res?.exceptionDetails) {
          throw new Error(res.exceptionDetails.exception?.description || res.exceptionDetails.text || "isolated evaluation failed");
        }
        return res?.result?.value;
      } catch (err) {
        if (attempt === 0 && /Cannot find context|Execution context was destroyed|No frame for given id/i.test(String(err?.message || ""))) {
          await sleep(100);
          continue;
        }
        throw err;
      }
    }
  };

  const refreshUrl = async () => {
    try {
      const href = await evalIsolated("location.href");
      if (typeof href === "string" && href) currentUrl = href;
    } catch {}
    return currentUrl;
  };

  const waitForDomReady = async (timeoutMs, firedPromise) => {
    const deadline = Date.now() + timeoutMs;
    let settled = false;
    firedPromise.then(() => { settled = true; });
    while (Date.now() < deadline) {
      if (settled) {
        await refreshUrl();
        return;
      }
      try {
        const state = await evalIsolated(`({ href: location.href, ready: document.readyState })`);
        if (state?.href) currentUrl = state.href;
        if (state?.ready === "interactive" || state?.ready === "complete") {
          if (state.href && state.href !== "about:blank") return;
        }
      } catch {}
      await sleep(Math.min(150, Math.max(1, deadline - Date.now())));
    }
    const err = new Error(`Timeout ${timeoutMs}ms exceeded`);
    err.name = "TimeoutError";
    throw err;
  };

  const dispatchClickAt = async (x, y) => {
    await send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y, buttons: 0 });
    lastMouseX = x;
    lastMouseY = y;
    await sleep(45 + Math.floor(Math.random() * 40));
    await send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", buttons: 1, clickCount: 1 });
    await sleep(55 + Math.floor(Math.random() * 45));
    await send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", buttons: 0, clickCount: 1 });
  };

  const dispatchKey = async (key) => {
    if (key === "Enter") {
      await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r", unmodifiedText: "\r" });
      await sleep(25);
      await send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
      return;
    }
    if (key === "Backspace") {
      await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8 });
      await sleep(20);
      await send("Input.dispatchKeyEvent", { type: "keyUp", key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8 });
      return;
    }
    await send("Input.dispatchKeyEvent", { type: "keyDown", key, text: key, unmodifiedText: key });
    await sleep(25 + Math.floor(Math.random() * 30));
    await send("Input.dispatchKeyEvent", { type: "keyUp", key });
  };

  const typeText = async (text, delay = 55) => {
    const baseDelay = Math.max(55, Number(delay) || 55);
    for (const ch of String(text || "")) {
      await send("Input.dispatchKeyEvent", { type: "keyDown", key: ch, text: ch, unmodifiedText: ch });
      await sleep(25 + Math.floor(Math.random() * 35));
      await send("Input.dispatchKeyEvent", { type: "keyUp", key: ch });
      await sleep(baseDelay + Math.floor(Math.random() * 45));
    }
  };

  const makeLocator = (steps, index = null) => ({
    locator(subSelector) {
      const spec = parseSelectorSpec(subSelector);
      const baseSteps = index === null ? steps : steps;
      return makeLocator([...baseSteps, { kind: "css", ...spec }], null);
    },
    getByRole(role, { name } = {}) {
      let patternSource = null;
      let patternFlags = "";
      let exactText = null;
      if (name instanceof RegExp) {
        patternSource = name.source;
        patternFlags = name.flags;
      } else if (typeof name === "string") {
        exactText = name;
      }
      return makeLocator([...steps, { kind: "role", role, patternSource, patternFlags, exactText }], null);
    },
    first() {
      return makeLocator(steps, 0);
    },
    nth(i) {
      return makeLocator(steps, i);
    },
    async count() {
      const expr = `(${buildQueryExpression(steps, index)}).length`;
      return Number(await evalIsolated(expr)) || 0;
    },
    async innerText() {
      const idx = index === null ? 0 : index;
      const expr = `(() => { const el = (${buildQueryExpression(steps, idx)})[0]; return el ? String(el.innerText || "") : ""; })()`;
      return String((await evalIsolated(expr)) ?? "");
    },
    async isVisible() {
      const idx = index === null ? 0 : index;
      const expr = `(() => {
        const el = (${buildQueryExpression(steps, idx)})[0];
        if (!el) return false;
        const r = el.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) return false;
        const s = getComputedStyle(el);
        return s.display !== "none" && s.visibility !== "hidden";
      })()`;
      return Boolean(await evalIsolated(expr));
    },
    async isEnabled() {
      const idx = index === null ? 0 : index;
      const expr = `(() => {
        const el = (${buildQueryExpression(steps, idx)})[0];
        return Boolean(el && !el.disabled && el.getAttribute("aria-disabled") !== "true");
      })()`;
      return Boolean(await evalIsolated(expr));
    },
    async evaluate(fn, arg) {
      const idx = index === null ? 0 : index;
      const argCode = arg === undefined ? "" : `, ${JSON.stringify(arg)}`;
      const expr = `(() => {
        const el = (${buildQueryExpression(steps, idx)})[0];
        if (!el) throw new Error("element not found");
        return (${fn.toString()})(el${argCode});
      })()`;
      return evalIsolated(expr);
    },
    async inputValue() {
      const idx = index === null ? 0 : index;
      const expr = `(() => {
        const el = (${buildQueryExpression(steps, idx)})[0];
        return el ? String(el.value ?? "") : "";
      })()`;
      return String((await evalIsolated(expr)) ?? "");
    },
    async click({ timeout = 8000 } = {}) {
      const idx = index === null ? 0 : index;
      const deadline = Date.now() + timeout;
      while (Date.now() < deadline) {
        const box = await evalIsolated(`(() => {
          const el = (${buildQueryExpression(steps, idx)})[0];
          if (!el) return null;
          let r = el.getBoundingClientRect();
          if (r.width <= 0 || r.height <= 0) return null;
          if (r.top < 0 || r.bottom > window.innerHeight) {
            el.scrollIntoView({ block: "center", inline: "center" });
            r = el.getBoundingClientRect();
          }
          return { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) };
        })()`).catch(() => null);
        if (box) {
          await dispatchClickAt(box.x, box.y);
          return;
        }
        await sleep(Math.min(100, Math.max(1, deadline - Date.now())));
      }
      const err = new Error(`Timeout ${timeout}ms waiting for clickable element`);
      err.name = "TimeoutError";
      throw err;
    },
    async fill(value = "") {
      const idx = index === null ? 0 : index;
      const info = await evalIsolated(`(() => {
        const el = (${buildQueryExpression(steps, idx)})[0];
        if (!el) return null;
        el.focus();
        const hadValue = Boolean(el.value);
        if (hadValue && typeof el.select === "function") el.select();
        return { hadValue };
      })()`);
      if (info?.hadValue) {
        await dispatchKey("Backspace");
        await sleep(50);
      }
      if (value) await typeText(String(value), 55);
    },
    async pressSequentially(text, { delay = 55 } = {}) {
      const idx = index === null ? 0 : index;
      await evalIsolated(`(() => {
        const el = (${buildQueryExpression(steps, idx)})[0];
        if (el) el.focus();
      })()`).catch(() => {});
      await typeText(text, delay);
      // Let React/Jetfuel state and Castle keystroke telemetry settle before clicking Continue.
      await sleep(900);
    },
  });

  context.cookies = async (urls) => {
    const params = Array.isArray(urls) && urls.length ? { urls } : {};
    const res = await send("Network.getCookies", params);
    return Array.isArray(res?.cookies) ? res.cookies : [];
  };

  const page = {
    url: () => currentUrl,
    viewportSize: () => viewport,
    waitForTimeout: (ms) => sleep(Math.max(0, Number(ms) || 0)),
    async evaluate(fn, ...args) {
      const serialized = args.map(a => JSON.stringify(a)).join(", ");
      const expr = typeof fn === "function" ? `(${fn.toString()})(${serialized})` : String(fn);
      return evalIsolated(expr);
    },
    async goto(url, { timeout = 60000 } = {}) {
      let resolveFired;
      const fired = new Promise(resolve => { resolveFired = resolve; });
      domContentWaiters.add(resolveFired);
      try {
        const nav = await send("Page.navigate", { url });
        if (nav?.errorText && nav.errorText !== "net::ERR_ABORTED") {
          throw new Error(`page.goto: ${nav.errorText} at ${url}`);
        }
        await waitForDomReady(timeout, fired);
        return { status: () => 200, url: () => currentUrl };
      } finally {
        domContentWaiters.delete(resolveFired);
      }
    },
    async reload({ timeout = 60000 } = {}) {
      let resolveFired;
      const fired = new Promise(resolve => { resolveFired = resolve; });
      domContentWaiters.add(resolveFired);
      try {
        await send("Page.reload", {});
        await waitForDomReady(timeout, fired);
      } finally {
        domContentWaiters.delete(resolveFired);
      }
    },
    mouse: {
      async move(x, y, { steps = 1 } = {}) {
        const count = Math.max(1, Number(steps) || 1);
        const startX = lastMouseX;
        const startY = lastMouseY;
        for (let i = 1; i <= count; i++) {
          const nx = Math.round(startX + ((x - startX) * i) / count);
          const ny = Math.round(startY + ((y - startY) * i) / count);
          await send("Input.dispatchMouseEvent", { type: "mouseMoved", x: nx, y: ny, buttons: 0 });
          lastMouseX = nx;
          lastMouseY = ny;
          if (count > 1) await sleep(15);
        }
      },
      async wheel(deltaX, deltaY) {
        await send("Input.dispatchMouseEvent", {
          type: "mouseWheel",
          x: lastMouseX || 400,
          y: lastMouseY || 360,
          deltaX: Number(deltaX) || 0,
          deltaY: Number(deltaY) || 0,
        });
      },
    },
    keyboard: {
      press: (key) => dispatchKey(key),
    },
    locator: (selector) => makeLocator([{ kind: "css", ...parseSelectorSpec(selector) }], null),
    getByRole: (role, opts = {}) => {
      let patternSource = null;
      let patternFlags = "";
      let exactText = null;
      if (opts.name instanceof RegExp) {
        patternSource = opts.name.source;
        patternFlags = opts.name.flags;
      } else if (typeof opts.name === "string") {
        exactText = opts.name;
      }
      return makeLocator([{ kind: "role", role, patternSource, patternFlags, exactText }], null);
    },
  };

  const close = async () => {
    if (closed) return;
    closed = true;
    try { ws.close(); } catch {}
    rejectAll(new Error("CDP session closed"));
  };

  return { context, page, close };
}
