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
