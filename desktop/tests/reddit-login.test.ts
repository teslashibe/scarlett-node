import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import test from "node:test";
import { layout } from "../src/layout.ts";

test("Reddit offers a browser flow and keeps session paste separate", () => {
  assert.match(layout, /Sign in to Reddit/);
  for (const id of ["start", "finish", "cancel"])
    assert.match(layout, new RegExp(`id="reddit-window-${id}" type="button"`));
  assert.match(layout, /<details id="reddit-paste">[\s\S]*id="reddit-session"/);
});

test(
  "Reddit uses one isolated proxied window and waits for Finish before checking the session",
  { timeout: 10000 },
  async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "reddit-window-"));
    const moduleDir = join(dir, "node_modules", "playwright");
    mkdirSync(moduleDir, { recursive: true });
    const script = readFileSync(new URL("../../internal/xloginruntime/reddit.cjs", import.meta.url), "utf8");
    writeFileSync(
      join(moduleDir, "index.js"),
      `
const assert=require('node:assert/strict');
let checks=0;
exports.chromium={launch:async options=>{
  assert.equal(options.headless,false);
  assert.equal(options.chromiumSandbox,true);
  assert.deepEqual(options.proxy,{server:'http://127.0.0.1:8888'});
  return {
    once:()=>{},close:async()=>{},newContext:async()=>({
      newPage:async()=>({
        goto:async url=>{assert.equal(url,'https://www.reddit.com/login/');return {status:()=>200}},
        url:()=> 'https://www.reddit.com/login/'
      }),
      cookies:async url=>{
        assert.equal(url,'https://www.reddit.com/');
        const fields=['token_v2','reddit_session','unrelated'];
        if(++checks===2) fields.push('csrf_token');
        const cookies=fields.map(name=>({name,value:'synthetic',domain:'.reddit.com'}));
        cookies.push({name:'token_v2',value:'wrong',domain:'unrelated.invalid'});
        return cookies;
      }
    })
  };
}};`,
    );
    const child = spawn(process.execPath, ["-e", script], { cwd: dir, stdio: ["pipe", "pipe", "ignore"] });
    t.after(() => {
      child.kill();
      rmSync(dir, { recursive: true, force: true });
    });
    const exit = once(child, "exit");
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    const send = async (message: object) => {
      child.stdin.write(JSON.stringify(message) + "\n");
      const next = await lines.next();
      assert.ok(!next.done);
      return JSON.parse(next.value);
    };
    assert.deepEqual(
      await send({ action: "open", browser: "synthetic", proxy: { server: "http://127.0.0.1:8888" } }),
      { status: "pending" },
    );
    assert.deepEqual(await send({ action: "finish" }), { status: "pending" });
    assert.deepEqual(await send({ action: "finish" }), {
      status: "complete",
      cookies: { token_v2: "synthetic", csrf_token: "synthetic", reddit_session: "synthetic" },
    });
    assert.equal((await exit)[0], 0);
  },
);
