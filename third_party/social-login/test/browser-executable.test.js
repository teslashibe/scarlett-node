import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";

process.env.CAP_BROWSER_EXECUTABLE_PATH = "";
const { chromium } = await import("playwright");
const { __test: runtime } = await import("../src/runtime/legacy.js");

test("CDP uses system Chrome when present and Playwright Chromium otherwise", t => {
  const system = process.platform === "darwin"
    ? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    : process.platform === "linux" ? "/opt/google/chrome/chrome" : "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";
  let systemExists = false;
  t.mock.method(fs, "existsSync", () => systemExists);
  t.mock.method(chromium, "executablePath", () => "/playwright/bundled/chromium");
  assert.equal(runtime.cdpBrowserExecutable(), "/playwright/bundled/chromium");
  systemExists = true;
  assert.equal(runtime.cdpBrowserExecutable(), system);
});

test("CDP launch flags match headless and Linux sandbox settings", () => {
  const base = { port: 9222, dir: "/private/profile", proxyUrl: "http://proxy.example:8080" };
  for (const noSandbox of [undefined, "true"]) {
    const args = runtime.cdpBrowserArgs({ ...base, platform: "linux", headless: true, noSandbox });
    assert.ok(args.includes("--headless=new"));
    assert.ok(args.includes("--no-sandbox"));
    assert.ok(args.includes("--proxy-server=http://proxy.example:8080"));
    assert.ok(args.includes("--user-data-dir=/private/profile"));
  }
  const sandboxed = runtime.cdpBrowserArgs({ ...base, platform: "linux", headless: true, noSandbox: "false" });
  assert.ok(sandboxed.includes("--headless=new"));
  assert.equal(sandboxed.includes("--no-sandbox"), false);
  const linuxVisible = runtime.cdpBrowserArgs({ ...base, platform: "linux", headless: false });
  assert.equal(linuxVisible.includes("--headless=new"), false);
  assert.ok(linuxVisible.includes("--no-sandbox"));
  const macVisible = runtime.cdpBrowserArgs({ ...base, platform: "darwin", headless: false });
  assert.equal(macVisible.includes("--headless=new"), false);
  assert.equal(macVisible.includes("--no-sandbox"), false);
});
