// One visible, temporary browser per sign-in. No access to an existing browser
// profile. The operator completes Reddit's login and asks Scarlett to finish.
"use strict";
const { createInterface } = require("node:readline");
const { chromium } = require("./node_modules/playwright");
const home = "https://www.reddit.com/";
const reply = (value) => process.stdout.write(JSON.stringify(value) + "\n");
let browser;
let closing = false;
async function close() {
  if (closing) return;
  closing = true;
  const deadline = setTimeout(() => process.exit(1), 3500);
  try {
    await browser?.close();
  } finally {
    clearTimeout(deadline);
    process.exit(0);
  }
}
async function run() {
  const owner = createInterface({ input: process.stdin, crlfDelay: Infinity });
  owner.once("close", close);
  let context;
  for await (const line of owner) {
    const request = JSON.parse(line);
    if (!context && request.action === "open" && request.proxy?.server) {
      browser = await chromium.launch({
        executablePath: request.browser,
        proxy: request.proxy,
        headless: false,
        chromiumSandbox: true,
        timeout: 25000,
      });
      browser.once("disconnected", close);
      context = await browser.newContext({ viewport: null });
      const page = await context.newPage();
      const response = await page.goto(home + "login/", { waitUntil: "commit", timeout: 30000 });
      if (!response || response.status() >= 400 || new URL(page.url()).origin !== new URL(home).origin)
        throw new Error("Reddit unavailable");
      reply({ status: "pending" });
      continue;
    }
    if (request.action !== "finish" || !context) break;
    const cookies = Object.create(null);
    const required = ["token_v2", "reddit_session", "csrf_token"];
    for (const cookie of await context.cookies(home)) {
      if (
        required.includes(cookie.name) &&
        ["reddit.com", "www.reddit.com"].includes(cookie.domain.replace(/^\./, ""))
      )
        cookies[cookie.name] = cookie.value;
    }
    if (!required.every((name) => cookies[name])) {
      reply({ status: "pending" });
      continue;
    }
    // Wait for the private pipe to flush before disposing the browser.
    await new Promise((resolve) =>
      process.stdout.write(JSON.stringify({ status: "complete", cookies }) + "\n", resolve),
    );
    return;
  }
}
run()
  .catch(() => {
    if (!closing) reply({ status: "failed" });
  })
  .finally(close);
