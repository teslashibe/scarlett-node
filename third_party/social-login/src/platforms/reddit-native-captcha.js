import { currentLoginBudget, loginSleep } from "../runtime/login-budget.js";
import crypto from "node:crypto";

// Exact target codes from CapSolver's ReCaptchaV2Classification contract.
// Only these visible English targets are accepted within one bound widget.
const TARGETS = new Map([
  ["/m/0pg52", ["taxi", "taxis"]], ["/m/01bjv", ["bus", "buses"]],
  ["/m/02yvhj", ["school bus", "school buses"]], ["/m/04_sv", ["motorcycle", "motorcycles"]],
  ["/m/013xlm", ["tractor", "tractors"]], ["/m/01jk_4", ["chimney", "chimneys"]],
  ["/m/014xcs", ["crosswalk", "crosswalks"]], ["/m/015qff", ["traffic light", "traffic lights"]],
  ["/m/0199g", ["bicycle", "bicycles"]], ["/m/015qbp", ["parking meter", "parking meters"]],
  ["/m/0k4j", ["car", "cars"]], ["/m/015kr", ["bridge", "bridges"]],
  ["/m/019jd", ["boat", "boats"]], ["/m/0cdl1", ["palm tree", "palm trees"]],
  ["/m/09d_r", ["mountain", "mountains", "hill", "hills", "mountains or hills"]],
  ["/m/01pns0", ["fire hydrant", "fire hydrants"]], ["/m/01lynh", ["stairs"]],
]);

// Trusted runtime code may hand the existing fence one already-validated
// credential Request. A second approval requires the exact first HTTP 401 receipt.
const credentialRequests = new WeakMap();
const loginAuxiliaryRequests = new WeakMap();
const loginCaptchaRequests = new WeakMap();
export function approveRedditCredentialRequest(page, request, budget, previousResponse) {
  budget?.check();
  const previous = credentialRequests.get(page);
  if (previous && (previous.ordinal !== 1 || previous.budget !== budget ||
    previousResponse?.request() !== previous.request || previousResponse.status() !== 401) ||
    !previous && previousResponse || request.method() !== "POST" || request.isNavigationRequest() ||
    request.redirectedFrom() || request.frame() !== page.mainFrame() ||
    request.url() !== "https://www.reddit.com/svc/shreddit/account/login") return false;
  credentialRequests.set(page, { request, budget, consumed: false, ordinal: previous ? 2 : 1 });
  return true;
}

// The site may perform a username-only OIDC lookup while typing. Trusted code
// binds its exact Request; the page cannot replay it.
export function approveRedditLoginAuxiliaryRequest(page, request, budget) {
  budget?.check();
  if (loginAuxiliaryRequests.has(page) || request.method() !== "POST" || request.isNavigationRequest() ||
    request.redirectedFrom() || request.frame() !== page.mainFrame() ||
    request.url() !== "https://www.reddit.com/svc/shreddit/account/login/check_is_oidc_required") return false;
  loginAuxiliaryRequests.set(page, { request, budget, consumed: false });
  return true;
}

// Only trusted runtime validation can authorize the site's one native
// CreateCaptchaToken Request. This is not a general GraphQL allowance.
export function approveRedditLoginCaptchaRequest(page, request, budget) {
  budget?.check();
  if (loginCaptchaRequests.has(page) || request.method() !== "POST" || request.isNavigationRequest() ||
    request.redirectedFrom() || request.frame() !== page.mainFrame() ||
    request.url() !== "https://www.reddit.com/svc/shreddit/graphql") return false;
  loginCaptchaRequests.set(page, { request, budget, consumed: false });
  return true;
}

class NativeCaptchaError extends Error {
  constructor(reason) { super("unsupported native CAPTCHA state"); this.reason = reason; }
}
const fail = (reason = "state_unsupported") => { throw new NativeCaptchaError(reason); };
const nativeLog = (event, diagnostic, reason) => console.log(JSON.stringify({
  event: diagnostic.purpose === "credential_checkbox" ? event.replace("reddit_prelogin_native_", "reddit_login_checkbox_native_") : event,
  ...diagnostic, ...(reason ? { reason } : {}),
}));

export function nativeFailureReason(error, stage, budget, now = Date.now()) {
  const abortedCode = budget?.signal.aborted ? budget.signal.reason?.code : undefined;
  return ["deadline_exceeded", "request_cancelled"].includes(abortedCode) ? abortedCode :
    budget && !budget.signal.aborted && now >= budget.deadline ? "deadline_exceeded" :
      error instanceof NativeCaptchaError ? error.reason :
        ["deadline_exceeded", "request_cancelled", "attempts_exhausted"].includes(error?.code) ? error.code :
          stage === "checkbox_click" && error?.name === "TimeoutError" ? "checkbox_click_timeout" :
            stage === "solver_body" ? "solver_response_unreadable" : "operation_failed";
}

function gridDOMBinding({ dynamic = false } = {}) {
  const table = document.querySelector("table.rc-imageselect-table-33, table.rc-imageselect-table-44");
  const instruction = document.querySelector(".rc-imageselect-desc-wrapper");
  const tiles = [...table.querySelectorAll(".rc-imageselect-tile")];
  return { document, table, instruction, target: instruction.querySelector("strong"), tiles,
    images: tiles.map(tile => tile.querySelector("img")), size: table.classList.contains("rc-imageselect-table-33") ? 3 : 4,
    button: document.querySelector("#recaptcha-verify-button"), moreError: document.querySelector(".rc-imageselect-error-dynamic-more"), dynamic, candidate: null };
}

function recaptchaFrame(frame, page, path, challenge) {
  try {
    const url = new URL(frame.url());
    return frame.parentFrame() === page.mainFrame() && url.protocol === "https:" &&
      ["www.google.com", "www.recaptcha.net"].includes(url.hostname) && !url.username && !url.password && !url.port &&
      url.pathname === path && url.searchParams.getAll("k").length === 1 && url.searchParams.get("k") === challenge.sitekey &&
      (!path.endsWith("/anchor") || url.searchParams.getAll("size").length === 1 && url.searchParams.get("size") === "normal");
  } catch { return false; }
}

// Read pixels from already loaded native full images and replacement tiles.
// No second image fetch,
// browser identity change, provider cookie import, or extension is involved.
function gridState({ binding, replacementIndex, completionBinding, previousBinding, allowRetainedInstruction = false, allowDynamicMore = false, composite = false, allowUnchangedComposite = false, namespace = "api2" } = {}) {
  const normalize = text => String(text || "").replace(/\s+/g, " ").trim();
  const visible = element => element && element.getClientRects().length > 0 && getComputedStyle(element).visibility === "visible";
  const grids = document.querySelectorAll("table.rc-imageselect-table-33, table.rc-imageselect-table-44");
  const instructions = document.querySelectorAll(".rc-imageselect-desc-wrapper");
  if (completionBinding) {
    if (completionBinding.document !== document) return { completionTransition: "node_changed" };
    if (!grids.length && !instructions.length && !completionBinding.table.isConnected && !completionBinding.instruction.isConnected) {
      return { completionTransition: "detached" };
    }
    const completionTiles = grids.length === 1 ? [...grids[0].querySelectorAll(".rc-imageselect-tile")] : [];
    if (grids.length !== 1 || instructions.length !== 1 || grids[0] !== completionBinding.table ||
      instructions[0] !== completionBinding.instruction ||
      instructions[0].querySelectorAll("strong").length !== 1 ||
      instructions[0].querySelector("strong") !== completionBinding.target ||
      completionTiles.length !== completionBinding.tiles.length ||
      completionTiles.some((tile, index) => tile !== completionBinding.tiles[index] ||
        tile.querySelectorAll("img").length !== 1 || tile.querySelector("img") !== completionBinding.images[index])) return { completionTransition: "node_changed" };
    // After the sole Verify, Google's presentation can disappear while its
    // callback is pending. Only the original fenced POST can complete login.
    if (!visible(grids[0]) || !visible(instructions[0])) return { completionTransition: "hidden" };
  }
  if (!grids.length || !instructions.length) return null;
  if (grids.length !== 1 || instructions.length !== 1 || !visible(grids[0]) || !visible(instructions[0])) return { unsupported: "layout" };
  const table = grids[0];
  const size = table.classList.contains("rc-imageselect-table-33") ? 3 : 4;
  if (table.classList.contains("rc-imageselect-table-33") && table.classList.contains("rc-imageselect-table-44")) return { unsupported: "layout" };
  const tiles = [...table.querySelectorAll(".rc-imageselect-tile")];
  const targets = instructions[0].querySelectorAll("strong");
  if (table.rows.length !== size || [...table.rows].some(row => row.cells.length !== size ||
    [...row.cells].some(cell => !cell.classList.contains("rc-imageselect-tile"))) ||
    tiles.length !== size * size || targets.length !== 1 || !visible(targets[0])) return { unsupported: "layout" };
  const images = tiles.map(tile => tile.querySelectorAll("img"));
  if (images.some((items, index) => items.length !== 1 || !visible(tiles[index]) || !visible(items[0]))) return { unsupported: "layout" };
  if (previousBinding && (previousBinding.document !== document || table === previousBinding.table ||
    !allowRetainedInstruction && (instructions[0] === previousBinding.instruction || targets[0] === previousBinding.target) ||
    tiles.some((tile, index) => previousBinding.tiles.includes(tile) || previousBinding.images.includes(images[index][0])))) {
    return { unsupported: "layout" };
  }
  if (binding && (binding.document !== document || size !== binding.size || binding.table !== table || binding.instruction !== instructions[0] || binding.target !== targets[0] ||
    binding.button !== document.querySelector("#recaptcha-verify-button") ||
    tiles.some((tile, index) => tile !== binding.tiles[index] || index !== replacementIndex && images[index][0] !== binding.images[index]))) return { unsupported: "layout" };
  const pending = tiles.flatMap((tile, index) => tile.classList.contains("rc-imageselect-dynamic-selected") ? [index] : []);
  if ([...document.querySelectorAll(".rc-imageselect-dynamic-selected")].some(element => !tiles.includes(element))) return { unsupported: "dynamic", dynamicReason: "foreign_marker" };
  if (pending.some(index => !binding || index !== replacementIndex)) return { unsupported: "dynamic", dynamicReason: "pending_tile" };
  const moreErrors = [...document.querySelectorAll(".rc-imageselect-error-dynamic-more")];
  if (moreErrors.some(visible) && !(allowDynamicMore && binding?.dynamic && size === 3 &&
    moreErrors.length === 1 && moreErrors[0] === binding.moreError)) return { unsupported: "dynamic", dynamicReason: "more_visible" };
  // A valid newly inserted native image can have no currentSrc before loading.
  if (images.some(([item]) => !item.complete || !item.naturalWidth)) return null;
  const slots = [];
  let fullImage, source = "", pixels = "";
  for (const [image] of images) {
    let url;
    try { url = new URL(image.currentSrc); } catch { return { unsupported: "source" }; }
    if (url.protocol !== "https:" || !["www.google.com", "www.recaptcha.net"].includes(url.hostname) ||
      url.username || url.password || url.port || url.pathname !== `/recaptcha/${namespace}/payload`) return { unsupported: "source" };
    const full = image.naturalWidth >= 300 && image.naturalWidth <= 1024 && image.naturalHeight === image.naturalWidth;
    const single = Boolean(binding?.dynamic) && size === 3 && image.naturalWidth === 100 && image.naturalHeight === 100;
    if (!full && !single) return { unsupported: "geometry" };
    if (!image.classList.contains(full ? `rc-image-tile-${size}${size}` : "rc-image-tile-11")) return { unsupported: "layout" };
    if (full) {
      if (fullImage && (image.currentSrc !== source || image.naturalWidth !== fullImage.naturalWidth)) return { unsupported: "source" };
      fullImage ||= image; source = image.currentSrc;
    }
    slots.push({ source: image.currentSrc, width: image.naturalWidth, pixels: "" });
  }
  const capture = image => {
    const canvas = document.createElement("canvas");
    canvas.width = image.naturalWidth; canvas.height = image.naturalHeight;
    const context = canvas.getContext("2d");
    if (!context) return null;
    try { context.drawImage(image, 0, 0); return canvas.toDataURL("image/png").split(",")[1]; } catch { return null; }
  };
  if (fullImage) pixels = capture(fullImage);
  for (let index = 0; index < slots.length; index++) {
    slots[index].pixels = slots[index].width === 100 ? capture(images[index][0]) : pixels;
    if (!slots[index].pixels || slots[index].pixels.length > 2_000_000) return { unsupported: "pixels" };
  }
  const selected = tiles.flatMap((tile, index) => tile.classList.contains("rc-imageselect-tileselected") ? [index] : []);
  if (replacementIndex !== undefined) {
    const image = images[replacementIndex][0];
    if (pending.length || selected.length) {
      if (selected.some(index => index !== replacementIndex)) return { unsupported: "dynamic" };
      return null;
    }
    if (image === binding.images[replacementIndex] || image.naturalWidth !== 100) return null;
    // One selected slot owns one native replacement node until its stable pixels
    // have been classified. Replacing that node again is an uncertain receipt.
    if (binding.candidate && binding.candidate !== image) return { unsupported: "layout" };
    binding.candidate = image;
  }
  let compositePixels;
  if (composite) {
    const boundMoreError = moreErrors.length === (binding?.moreError ? 1 : 0) &&
      (!binding?.moreError || moreErrors[0] === binding.moreError);
    if (!binding?.dynamic || size !== 3 || selected.length || pending.length || !boundMoreError ||
      (!allowUnchangedComposite && !moreErrors.some(visible))) return { unsupported: "dynamic", dynamicReason: "composite_state" };
    const canvas = document.createElement("canvas"); canvas.width = canvas.height = 300;
    const context = canvas.getContext("2d");
    if (!context) return { unsupported: "pixels" };
    try {
      images.forEach(([image], index) => {
        const x = index % 3 * 100, y = Math.floor(index / 3) * 100;
        if (image.naturalWidth === 100) context.drawImage(image, x, y, 100, 100);
        else {
          const edge = image.naturalWidth / 3;
          context.drawImage(image, index % 3 * edge, Math.floor(index / 3) * edge, edge, edge, x, y, 100, 100);
        }
      });
      compositePixels = canvas.toDataURL("image/png").split(",")[1];
    } catch { return { unsupported: "pixels" }; }
    if (!compositePixels || compositePixels.length > 2_000_000) return { unsupported: "pixels" };
  }
  const buttons = document.querySelectorAll("#recaptcha-verify-button");
  const label = buttons.length === 1 && visible(buttons[0]) && !buttons[0].disabled ? normalize(buttons[0].innerText).toLowerCase() : "";
  const rejections = [["dynamic_more", ".rc-imageselect-error-dynamic-more"],
    ["select_more", ".rc-imageselect-error-select-more"], ["incorrect", ".rc-imageselect-incorrect-response"]]
    .flatMap(([reason, selector]) => [...document.querySelectorAll(selector)].filter(visible).map(() => reason));
  return {
    size, source, pixels, slots, target: normalize(targets[0].innerText).toLowerCase(),
    instruction: normalize(instructions[0].innerText).toLowerCase(), selected, pending,
    rejection: rejections.length > 1 ? "ambiguous" : rejections[0] ?? "none",
    completionAction: ["verify", "skip", "next"].includes(label) ? label : "unsupported",
    ...(composite ? { compositePixels } : {}),
  };
}

export function staticGridQuestion(state, diagnostic) {
  if (!state || ![3, 4].includes(state.size) || typeof state.target !== "string" || typeof state.instruction !== "string") {
    if (diagnostic) diagnostic.instructionVariant = "malformed";
    fail("grid_question_malformed");
  }
  // Google's image template places the article inside strong for fire hydrant,
  // and outside strong for bus/school bus. Preserve those exact size-3 forms.
  const target = state.size === 3 && state.target === "a fire hydrant" ? "fire hydrant" : state.target;
  const entries = [...TARGETS].filter(([, names]) => names.includes(target));
  const prefix = `select all ${state.size === 3 ? "images" : "squares"} with ${state.target}`;
  const prefixes = [[prefix, target !== state.target]];
  if (state.size === 3 && ["bus", "school bus"].includes(state.target)) prefixes.push([`select all images with a ${state.target}`, true]);
  let instructionVariant = "unknown";
  for (const [text, article] of prefixes) {
    if ((article ? [`${text}.`] : [text, `${text}.`]).includes(state.instruction)) {
      instructionVariant = article ? "static_article_bare" : "static_bare";
      break;
    }
    if (!article && [`${text} if there are none, click skip`, `${text} if there are none, click skip.`,
      `${text}. if there are none, click skip`, `${text}. if there are none, click skip.`].includes(state.instruction)) {
      instructionVariant = "static_skip";
      break;
    }
  }
  if (instructionVariant === "unknown") {
    if (state.instruction.includes("click verify once there are none left")) instructionVariant = "dynamic_none_left";
    else if (state.instruction.startsWith(`select all ${state.size === 3 ? "squares" : "images"} with `)) instructionVariant = "prefix_mismatch";
  }
  if (diagnostic) Object.assign(diagnostic, { gridSize: state.size, targetSupported: entries.length === 1, instructionVariant });
  if (entries.length !== 1) fail("grid_target_unsupported");
  if (!instructionVariant.startsWith("static_")) fail("grid_instruction_unsupported");
  return entries[0][0];
}

function nativeGridQuestion(state, diagnostic) {
  try { return { question: staticGridQuestion(state, diagnostic), dynamic: false }; }
  catch (error) {
    if (!(error instanceof NativeCaptchaError) || error.reason !== "grid_instruction_unsupported" || state.size !== 3) throw error;
    const target = state.target === "a fire hydrant" ? "fire hydrant" : state.target;
    const entries = [...TARGETS].filter(([, names]) => names.includes(target));
    const prefixes = [[`select all images with ${state.target}`, target !== state.target]];
    if (["bus", "school bus"].includes(state.target)) prefixes.push([`select all images with a ${state.target}`, true]);
    const suffixes = ["click verify once there are none left", "click verify once there are none left."];
    const supported = prefixes.some(([prefix]) => [prefix, `${prefix}.`]
      .some(text => suffixes.some(suffix => [text + suffix, `${text} ${suffix}`].includes(state.instruction))));
    if (entries.length !== 1 || !supported) throw error;
    if (diagnostic) diagnostic.instructionVariant = "dynamic_none_left";
    return { question: entries[0][0], dynamic: true };
  }
}

export function classificationHasObject(response) {
  if (!response || response.errorId !== 0) fail("solver_error");
  if (response.status !== "ready") fail("solver_not_ready");
  const solution = response.solution;
  if (!solution || typeof solution !== "object" || Array.isArray(solution) ||
    Object.keys(solution).sort().join(",") !== "hasObject,size,type" || solution.type !== "single" ||
    solution.size !== 1 || typeof solution.hasObject !== "boolean") fail("solver_solution_unsupported");
  return solution.hasObject;
}

export function classificationObjects(response, size) {
  const solution = response?.solution;
  if (!response || response.errorId !== 0) fail("solver_error");
  if (response.status !== "ready") fail("solver_not_ready");
  if (!solution || typeof solution !== "object" ||
    Array.isArray(solution) || Object.keys(solution).sort().join(",") !== "objects,size,type" || solution.type !== "multi" ||
    solution.size !== size || ![3, 4].includes(size) || !Array.isArray(solution.objects) || solution.objects.length > size * size ||
    solution.objects.some(index => !Number.isInteger(index) || index < 0 || index >= size * size) ||
    new Set(solution.objects).size !== solution.objects.length) fail("solver_solution_unsupported");
  return [...solution.objects];
}

async function classifyGrid(state, challenge, { apiKey, timeoutMs, deadline, diagnostic, question, single = false }) {
  diagnostic.stage = "solver_configuration";
  if (!apiKey) fail("solver_unavailable");
  question ??= staticGridQuestion(state);
  const budget = currentLoginBudget();
  diagnostic.stage = "solver_budget";
  budget?.use("solver"); // Each synchronous createTask is a separately charged allowance.
  if (budget) diagnostic.solverReservations++;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(1, Math.min(timeoutMs, deadline - Date.now())));
  timer.unref?.();
  try {
    diagnostic.stage = "solver_request";
    const requestOptions = {
      method: "POST", headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ clientKey: apiKey, task: {
        type: "ReCaptchaV2Classification", image: state.pixels, question,
        websiteURL: challenge.websiteURL, websiteKey: challenge.sitekey,
      } }),
      signal: budget ? AbortSignal.any([controller.signal, budget.signal]) : controller.signal,
    };
    // This counts fetch invocations, not provider receipt or successful solves.
    diagnostic.solverDispatches++;
    const pending = fetch("https://api.capsolver.com/createTask", requestOptions);
    nativeLog("reddit_prelogin_native_solver_dispatched", diagnostic);
    const response = await pending;
    diagnostic.stage = "solver_response";
    if (Number.isInteger(response.status) && response.status >= 100 && response.status <= 599) diagnostic.solverHttpStatus = response.status;
    if (!response.ok || response.status !== 200) fail("solver_http_rejected");
    diagnostic.stage = "solver_body";
    const result = await response.json();
    diagnostic.stage = "solver_response";
    budget?.check();
    if (Date.now() >= deadline) fail("native_deadline_exceeded");
    return single ? classificationHasObject(result) : classificationObjects(result, state.size);
  } finally { clearTimeout(timer); }
}

// The route remains installed until this login page closes. Native callbacks
// can submit synchronously during checkbox/Verify; reserve the sole POST before
// any asynchronous inspection so concurrent callbacks cannot both pass.
// Both Reddit widgets use the same native image recipe. Each owner supplies
// its exact form guard and completion receipt; no page code grants a retry.
async function solveRedditNativeWidget(page, challenge, { ownerMatches, receiptStarted, completed,
  apiKey, timeoutMs, deadline, diagnostic, namespace = "api2", onChallengeBound }) {
  const budget = currentLoginBudget();
  const check = () => { budget?.check(); if (Date.now() >= deadline) fail("native_deadline_exceeded"); };
  const settled = () => { check(); return completed(); };
  const formMatches = ownerMatches;
  // Every native image round shares the operation's bounded solver allowance.
  const retainedSolverAllowance = 0;
  let gridBinding, completionBinding, frame, verifiedState;
  let dynamic = false, refinementUsed = false, refinementArmed = false, refinementPixels;
  if (!["api2", "enterprise"].includes(namespace)) fail("widget_namespace_unsupported");
  try {
    diagnostic.stage = "form_binding";
    const frames = (path) => page.frames().filter(frame => recaptchaFrame(frame, page, path, challenge));
    if (!await formMatches()) fail("form_mismatch");
    if (frames(`/recaptcha/${namespace}/anchor`).length !== 1) fail("anchor_frame_unsupported");
    const anchor = frames(`/recaptcha/${namespace}/anchor`)[0];
    const anchorURL = anchor.url();
    const checkbox = anchor.locator("#recaptcha-anchor");
    const anchorMatches = async () => {
      check();
      if (!await formMatches()) fail("form_changed");
      if (anchor.url() !== anchorURL || frames(`/recaptcha/${namespace}/anchor`).length !== 1 || frames(`/recaptcha/${namespace}/anchor`)[0] !== anchor) fail("anchor_changed");
    };
    const checkboxState = () => anchor.evaluate(() => {
      const controls = document.querySelectorAll("#recaptcha-anchor");
      const box = controls[0];
      const rect = box?.getBoundingClientRect();
      return { count: controls.length, checked: box?.getAttribute("aria-checked") ?? null,
        visible: Boolean(rect?.width && rect?.height && getComputedStyle(box).visibility === "visible") };
    });
    const freshRound = async () => {
      diagnostic.stage = "next_grid_readiness";
      const bound = async () => {
        check();
        const formValid = await formMatches();
        if (receiptStarted() || settled()) return false;
        if (!formValid || anchor.url() !== anchorURL || frames(`/recaptcha/${namespace}/anchor`).length !== 1 ||
          frames(`/recaptcha/${namespace}/anchor`)[0] !== anchor || frame.url() !== frameURL ||
          frames(`/recaptcha/${namespace}/bframe`).length !== 1 || frames(`/recaptcha/${namespace}/bframe`)[0] !== frame) fail("bound_state_changed");
        const visible = await (await frame.frameElement()).isVisible() && await (await anchor.frameElement()).isVisible();
        if (receiptStarted() || settled()) return false;
        return visible;
      };
      if (!await bound()) return null;
      // Next and Skip use an animated carousel and may retain the instruction wrapper.
      // Wait without solving or clicking until one fresh table is fully ready.
      const carouselAction = ["next", "skip"].includes(diagnostic.completionAction);
      if (carouselAction && await frame.evaluate(() => Boolean(document.querySelector(
        "table.rc-imageselect-carousel-leaving-left, table.rc-imageselect-carousel-entering-right")))) return null;
      const first = await frame.evaluate(gridState, { namespace, previousBinding: completionBinding,
        allowRetainedInstruction: carouselAction });
      if (receiptStarted() || settled()) return null;
      if (!first) return null;
      if (first.unsupported) {
        diagnostic.completionTransition = `${first.unsupported}_unsupported`;
        fail("next_grid_unsupported");
      }
      if (first.selected.length || first.pending.length) {
        diagnostic.completionTransition = "selection_not_reset";
        fail("next_grid_unsupported");
      }
      if (first.source === verifiedState.source || first.pixels === verifiedState.pixels) {
        diagnostic.completionTransition = "image_not_fresh";
        fail("next_grid_unsupported");
      }
      diagnostic.stage = "next_grid_question";
      const parsed = nativeGridQuestion(first, diagnostic);
      const snapshot = budget?.snapshot();
      if (!snapshot || snapshot.limits.solver - snapshot.attempts.solver <= retainedSolverAllowance) fail("solver_budget_reserved");
      const captured = await frame.evaluateHandle(gridDOMBinding, { dynamic: parsed.dynamic });
      let retained = false;
      try {
        await loginSleep(Math.min(250, Math.max(1, deadline - Date.now())));
        if (!await bound()) {
          if (receiptStarted() || settled()) return null;
          fail("next_grid_changed");
        }
        const second = await frame.evaluate(gridState, { namespace, completionBinding: captured, previousBinding: completionBinding, allowRetainedInstruction: carouselAction });
        if (receiptStarted() || settled()) return null;
        if (!second || second.unsupported || second.completionTransition || JSON.stringify(second) !== JSON.stringify(first)) fail("next_grid_changed");
        if (!await bound()) {
          if (receiptStarted() || settled()) return null;
          fail("next_grid_changed");
        }
        retained = true;
        return { state: first, binding: captured };
      } finally { if (!retained) await captured.dispose().catch(() => {}); }
    };
    const refineMore = async (unchanged = false) => {
      if (!dynamic || refinementUsed) fail("dynamic_refinement_exhausted");
      diagnostic.stage = "dynamic_refinement_readiness";
      const read = async () => {
        check();
        const formValid = await formMatches();
        if (receiptStarted() || settled()) return null;
        if (!formValid || anchor.url() !== anchorURL || frames(`/recaptcha/${namespace}/anchor`).length !== 1 ||
          frames(`/recaptcha/${namespace}/anchor`)[0] !== anchor || frame.url() !== frameURL || frames(`/recaptcha/${namespace}/bframe`).length !== 1 ||
          frames(`/recaptcha/${namespace}/bframe`)[0] !== frame || !await (await frame.frameElement()).isVisible() ||
          !await (await anchor.frameElement()).isVisible()) fail("bound_state_changed");
        const current = await frame.evaluate(gridState, { namespace, binding: gridBinding, completionBinding,
          allowDynamicMore: true, composite: true, allowUnchangedComposite: unchanged });
        if (receiptStarted() || settled()) return null;
        if (!current || current.unsupported || current.completionTransition || current.size !== 3 || current.selected.length || current.pending.length ||
          current.target !== verifiedState.target || current.instruction !== verifiedState.instruction ||
          current.source !== verifiedState.source || current.pixels !== verifiedState.pixels ||
          JSON.stringify(current.slots) !== JSON.stringify(verifiedState.slots) || current.completionAction !== "verify") fail("dynamic_refinement_changed");
        return current;
      };
      const first = await read();
      if (!first) return null;
      await loginSleep(Math.min(250, Math.max(1, deadline - Date.now())));
      const second = await read();
      if (!second) return null;
      if (JSON.stringify(second) !== JSON.stringify(first)) fail("dynamic_refinement_changed");
      const snapshot = budget?.snapshot();
      if (!snapshot || snapshot.limits.solver - snapshot.attempts.solver <= retainedSolverAllowance) fail("solver_budget_reserved");
      refinementUsed = true;
      diagnostic.refinementAttempts = (diagnostic.refinementAttempts || 0) + 1;
      diagnostic.refinementReason = unchanged ? "no_progress" : "more_visible";
      const { compositePixels, ...state } = first;
      return { refineGrid: state, refinementPixels: compositePixels };
    };
    const finish = async (allowNextGrid = false) => {
      diagnostic.stage = "native_completion";
      let unchangedSince;
      const transition = value => {
        diagnostic.stage = "native_completion";
        if (diagnostic.completionTransition !== value) {
          diagnostic.completionTransition = value;
          nativeLog("reddit_prelogin_native_transition", diagnostic);
        }
      };
      while (!settled()) {
        if (!receiptStarted() && verifiedState) {
          let current;
          if (page.frames().includes(frame)) {
            try {
              current = await frame.evaluate(gridState, { namespace, binding: gridBinding, completionBinding });
            } catch (error) {
              // The exact protected callback may discard the old frame during
              // this read. Never classify a stale snapshot after its receipt.
              if (receiptStarted() || settled()) continue;
              if (page.frames().includes(frame)) throw error;
            }
            if (receiptStarted() || settled()) continue;
          }
          const state = !page.frames().includes(frame) ? frames(`/recaptcha/${namespace}/bframe`).length ? "frame_changed" : "frame_detached" :
            frame.url() !== frameURL || frames(`/recaptcha/${namespace}/bframe`).length !== 1 ? "frame_changed" :
              current?.completionTransition || (current?.unsupported ? `${current.unsupported}_unsupported` : !current ? "not_ready" :
              current.target !== verifiedState.target ? "target_changed" :
                current.instruction !== verifiedState.instruction ? "instruction_changed" :
                  current.source !== verifiedState.source ? "source_changed" :
                    current.pixels !== verifiedState.pixels ? "pixels_changed" :
                      dynamic && JSON.stringify(current.slots) !== JSON.stringify(verifiedState.slots) ? "pixels_changed" : "unchanged");
          if (current?.dynamicReason) diagnostic.dynamicReason = current.dynamicReason;
          if (current?.selected) diagnostic.selectedCount = current.selected.length;
          if (current?.pending) diagnostic.pendingCount = current.pending.length;
          if (current?.rejection) diagnostic.rejection = current.rejection;
          transition(state);
          unchangedSince = state === "unchanged" ? unchangedSince ?? Date.now() : undefined;
          if (allowNextGrid && state === "dynamic_unsupported" && current.dynamicReason === "more_visible") {
            let refinement;
            try { refinement = await refineMore(); }
            catch (error) {
              if (receiptStarted() || settled()) continue;
              throw error;
            }
            if (receiptStarted() || settled()) continue;
            if (refinement) return refinement;
            continue;
          }
          if (allowNextGrid && state === "node_changed") {
            let nextGrid;
            try { nextGrid = await freshRound(); }
            catch (error) {
              if (receiptStarted() || settled()) continue;
              throw error;
            }
            if (receiptStarted() || settled()) {
              await nextGrid?.binding.dispose().catch(() => {});
              continue;
            }
            if (nextGrid) {
              diagnostic.stage = "native_completion";
              diagnostic.dynamicReason = undefined;
              transition("next_grid_ready");
              return { nextGrid: nextGrid.state, nextGridBinding: nextGrid.binding };
            }
            transition("not_ready");
            await loginSleep(Math.min(250, Math.max(1, deadline - Date.now())));
            continue;
          }
          if (!["hidden", "detached", "frame_detached", "not_ready", "unchanged"].includes(state)) fail("grid_changed_after_verify");
          // Some challenges leave the same dynamic grid visible without the
          // "select more" banner. Reclassify its current pixels once, including
          // every replacement, instead of waiting out the whole login budget.
          if (allowNextGrid && dynamic && !refinementUsed && unchangedSince !== undefined && Date.now() - unchangedSince >= 5000) {
            let refinement;
            try { refinement = await refineMore(true); }
            catch (error) {
              if (receiptStarted() || settled()) continue;
              throw error;
            }
            if (receiptStarted() || settled()) continue;
            if (refinement) return refinement;
          }
        }
        if (!receiptStarted() && unchangedSince !== undefined && Date.now() - unchangedSince >= 10000) fail("captcha_no_progress");
        await loginSleep(Math.min(250, Math.max(1, deadline - Date.now())));
      }
      return;
    };
    diagnostic.stage = "checkbox_readiness";
    nativeLog("reddit_prelogin_native_checkbox_wait", diagnostic);
    while (!settled()) {
      if (receiptStarted()) return await finish();
      try {
        await anchorMatches();
        const state = await checkboxState();
        check();
        if (receiptStarted() || settled()) return await finish();
        if (state.count > 1) fail("checkbox_ambiguous");
        if (state.count === 1 && state.checked !== null && state.checked !== "false") fail("checkbox_state_unsupported");
        if (state.count === 1 && state.visible && state.checked === "false") break;
      } catch (error) {
        // A protected native callback can discard the old document while a
        // readiness read is pending. Only its exact fenced receipt may finish.
        if (receiptStarted() || settled()) return await finish();
        throw error;
      }
      await loginSleep(Math.min(250, Math.max(1, deadline - Date.now())));
    }
    if (settled() || receiptStarted()) return await finish();
    diagnostic.stage = "checkbox_click";
    check();
    await anchorMatches();
    // Finish pointer hit-testing in the new cross-origin frame before the
    // single checkbox click, then recheck the bound control after hovering.
    await checkbox.hover({ timeout: Math.max(1, deadline - Date.now()) });
    const readyCheckbox = await checkboxState();
    check();
    if (readyCheckbox.count !== 1 || !readyCheckbox.visible || readyCheckbox.checked !== "false") fail("checkbox_changed");
    await checkbox.click({ timeout: Math.max(1, deadline - Date.now()) });
    diagnostic.stage = "challenge_frame";
    while (!settled()) {
      if (receiptStarted()) return await finish(); // Checkbox accepted without solver work.
      const challenges = frames(`/recaptcha/${namespace}/bframe`);
      if (challenges.length > 1) fail("challenge_frame_ambiguous");
      if (challenges.length === 1 && await (await challenges[0].frameElement()).isVisible()) { frame = challenges[0]; break; }
      await loginSleep(Math.min(250, Math.max(1, deadline - Date.now())));
    }
    if (settled()) return await finish();
    const frameURL = frame.url();
    onChallengeBound?.(frame, frameURL);
    let state;
    diagnostic.stage = "grid_readiness";
    while (!settled()) {
      state = await frame.evaluate(gridState, { namespace });
      if (state) break;
      await loginSleep(Math.min(250, Math.max(1, deadline - Date.now())));
    }
    if (settled() || receiptStarted()) return await finish();
    while (true) {
    if (!state) fail("grid_unsupported");
    if (state.dynamicReason) diagnostic.dynamicReason = state.dynamicReason;
    if (state.unsupported) fail(["layout", "dynamic", "source", "geometry", "pixels"].includes(state.unsupported) ? `grid_${state.unsupported}_unsupported` : "grid_unsupported");
    if (state.selected.length) fail("grid_unsupported");
    diagnostic.stage = "grid_question";
    if (!refinementArmed) diagnostic.round = (diagnostic.round || 0) + 1;
    const parsed = nativeGridQuestion(state, diagnostic);
    dynamic = parsed.dynamic;
    if (!gridBinding) gridBinding = await frame.evaluateHandle(gridDOMBinding, { dynamic });
    const boundMatches = async () => {
      check();
      if (receiptStarted() || settled() || !await formMatches() ||
        anchor.url() !== anchorURL || frames(`/recaptcha/${namespace}/anchor`).length !== 1 || frames(`/recaptcha/${namespace}/anchor`)[0] !== anchor ||
        frame.url() !== frameURL || frames(`/recaptcha/${namespace}/bframe`).length !== 1 || frames(`/recaptcha/${namespace}/bframe`)[0] !== frame ||
        !await (await frame.frameElement()).isVisible() || !await (await anchor.frameElement()).isVisible()) fail("bound_state_changed");
    };
    const sameQuestion = current => current && !current.unsupported && current.size === state.size &&
      current.target === state.target && current.instruction === state.instruction;
    const recheck = async (selected, expected = state) => {
      await boundMatches();
      const current = await frame.evaluate(gridState, { namespace, binding: gridBinding, allowDynamicMore: refinementArmed });
      if (!sameQuestion(current) || current.source !== expected.source || current.pixels !== expected.pixels ||
        dynamic && JSON.stringify(current.slots) !== JSON.stringify(expected.slots) ||
        current.selected.join(",") !== [...selected].sort((a, b) => a - b).join(",")) fail("grid_changed");
      return current;
    };
    const requireSolveAllowance = () => {
      // Every replacement is charged against the same bounded allowance.
      check();
      const snapshot = budget?.snapshot();
      if (!snapshot || snapshot.limits.solver - snapshot.attempts.solver <= retainedSolverAllowance) fail("solver_budget_reserved");
    };
    await recheck([]);
    if (dynamic) requireSolveAllowance();
    const options = { apiKey, timeoutMs, deadline, diagnostic, question: parsed.question };
    let objects;
    try { objects = await classifyGrid(refinementArmed ? { ...state, pixels: refinementPixels } : state, challenge, options); }
    catch (error) {
      if (receiptStarted() || settled()) return await finish();
      throw error;
    }
    if (receiptStarted() || settled()) return await finish();
    if (refinementArmed && !objects.length) fail("dynamic_refinement_empty");
    nativeLog("reddit_prelogin_native_classified", { ...diagnostic, gridSize: state.size, selectedCount: objects.length });
    let expected = state;
    const selected = [];
    diagnostic.stage = "grid_click";
    for (const index of objects) {
      if (!dynamic) {
        await recheck(selected);
        await frame.locator(".rc-imageselect-tile").nth(index).click({ timeout: Math.max(1, deadline - Date.now()) });
        selected.push(index);
        continue;
      }
      let hasObject = true;
      while (hasObject) {
        // A positive click requires its own remaining replacement solve.
        requireSolveAllowance();
        diagnostic.stage = "grid_click";
        await recheck([], expected);
        await frame.locator(".rc-imageselect-tile").nth(index).click({ timeout: Math.max(1, deadline - Date.now()) });
        diagnostic.stage = "replacement_readiness";
        let replacement, previous;
        while (true) {
          await boundMatches();
          const current = await frame.evaluate(gridState, { namespace, binding: gridBinding, replacementIndex: index, allowDynamicMore: refinementArmed });
          if (current?.dynamicReason) diagnostic.dynamicReason = current.dynamicReason;
          if (current?.unsupported) fail(["layout", "dynamic", "source", "geometry", "pixels"].includes(current.unsupported) ? `replacement_${current.unsupported}_unsupported` : "replacement_unsupported");
          if (current) {
            if (!sameQuestion(current) || current.slots.some((slot, slotIndex) => slotIndex !== index &&
              JSON.stringify(slot) !== JSON.stringify(expected.slots[slotIndex])) ||
              current.slots[index].source === expected.slots[index].source) fail("replacement_changed");
            if (previous) {
              if (JSON.stringify(current.slots) !== JSON.stringify(previous.slots)) fail("replacement_changed");
              replacement = current; break;
            }
            previous = current;
          } else if (previous) fail("replacement_changed");
          await loginSleep(Math.min(250, Math.max(1, deadline - Date.now())));
        }
        // Commit exactly the observed candidate node before dispatch; every
        // subsequent read binds all nine nodes and immutable solver pixels.
        await frame.evaluate(({ binding, index }) => {
          if (!binding.candidate || binding.tiles[index].querySelector("img") !== binding.candidate) throw new Error("replacement changed");
          binding.images[index] = binding.candidate; binding.candidate = null;
        }, { binding: gridBinding, index });
        expected = replacement;
        await recheck([], expected);
        requireSolveAllowance();
        hasObject = await classifyGrid({ pixels: expected.slots[index].pixels }, challenge, { ...options, single: true });
        diagnostic.stage = "replacement_classified";
        await recheck([], expected);
      }
    }
    diagnostic.stage = "grid_verify";
    const allowSkip = !dynamic && !selected.length && diagnostic.instructionVariant === "static_skip";
    const allowNext = !dynamic && state.size === 4 && selected.length > 0 && diagnostic.instructionVariant === "static_skip";
    const actionMatches = async () => {
      const current = await recheck(selected, expected);
      diagnostic.completionAction = current.completionAction;
      if (current.completionAction !== "verify" && !(allowSkip && current.completionAction === "skip") &&
          !(allowNext && current.completionAction === "next")) fail("verify_unsupported");
      return current.completionAction;
    };
    const completionAction = await actionMatches();
    completionBinding = await frame.evaluateHandle(gridDOMBinding);
    if (await actionMatches() !== completionAction) fail("verify_unsupported");
    verifiedState = expected;
    diagnostic.verifyAttempts = (diagnostic.verifyAttempts || 0) + 1;
    nativeLog("reddit_prelogin_native_action", diagnostic);
    const button = await gridBinding.getProperty("button");
    try { check(); await button.asElement().click({ timeout: Math.max(1, deadline - Date.now()) }); }
    finally { await button.dispose(); }
    refinementArmed = false;
    const completed = await finish(true);
    if (completed === undefined) return;
    if (completed.refineGrid) {
      state = completed.refineGrid; refinementPixels = completed.refinementPixels; refinementArmed = true;
      await completionBinding.dispose().catch(() => {}); completionBinding = undefined;
      if (receiptStarted() || settled()) return await finish();
      continue;
    }
    state = completed.nextGrid;
    await gridBinding?.dispose().catch(() => {});
    await completionBinding.dispose().catch(() => {});
    gridBinding = completed.nextGridBinding;
    completionBinding = undefined;
    refinementUsed = false;
    diagnostic.refinementReason = undefined;
    diagnostic.completionTransition = undefined;
    diagnostic.completionAction = undefined;
    }
  } finally {
    await completionBinding?.dispose().catch(() => {});
    await gridBinding?.dispose().catch(() => {});
  }
}

// Only the native credential owner may enter this path after its first exact
// HTTP 401 receipt. Success is its fresh, bound Enterprise checkbox callback.
export async function clearRedditNativeLoginCheckbox(page, challenge, options) {
  const diagnostic = { stage: "form_binding", solverReservations: 0, solverDispatches: 0, postAttempts: 0,
    purpose: "credential_checkbox" };
  nativeLog("reddit_prelogin_native_started", diagnostic);
  try {
    await solveRedditNativeWidget(page, challenge, { ...options, namespace: "enterprise", diagnostic });
  } catch (error) {
    nativeLog("reddit_prelogin_native_failed", diagnostic, nativeFailureReason(error, diagnostic.stage, currentLoginBudget()));
    throw error;
  }
}

export async function clearRedditNativeCaptcha(context, page, challenge, { formGuard, apiKey, timeoutMs, episodeTimeoutMs = timeoutMs }) {
  const budget = currentLoginBudget();
  const deadline = Math.min(Date.now() + episodeTimeoutMs, budget?.deadline ?? Infinity);
  const check = () => { budget?.check(); if (Date.now() >= deadline) fail("native_deadline_exceeded"); };
  const diagnostic = { stage: "form_binding", solverReservations: 0, solverDispatches: 0, postAttempts: 0 };
  let formBinding;
  nativeLog("reddit_prelogin_native_started", diagnostic);
  try {
    formBinding = await page.evaluateHandle(() => ({
      form: document.forms[0], response: document.forms[0]?.querySelector('textarea[name="g-recaptcha-response"]'),
      widget: document.forms[0]?.querySelector("[data-sitekey]"),
    }));
    const formMatches = async (matchResponse) => Boolean(await page.evaluate(formGuard, {
      expectedSitekey: challenge.sitekey, expectedWebsiteURL: challenge.websiteURL,
      expectedFormAction: challenge.formAction, expectedBinding: formBinding, matchResponse,
    }));
    diagnostic.stage = "submission_fence";
    let postCount = 0;
    let postAllowed = false;
    let invalidPost = false;
    let postFailureReason = "post_rejected";
    let allowedRequest;
    let postResponse;
    let authorizations = 0;
    let authorizedToken;
    let resolveAuthorization;
    const authorized = new Promise(resolve => { resolveAuthorization = resolve; });
    const nativeFence = { name: `redditNativeFence_${crypto.randomBytes(16).toString("hex")}`, nonce: crypto.randomBytes(32).toString("hex") };
    await page.exposeBinding(nativeFence.name, (source, snapshot) => {
      authorizations++;
      if (source.frame !== page.mainFrame() || authorizations !== 1 || snapshot?.nonce !== nativeFence.nonce ||
        snapshot.accepted !== true || typeof snapshot.token !== "string" || !/^[A-Za-z0-9_.-]{20,16384}$/.test(snapshot.token)) {
        invalidPost = true;
        postFailureReason = "callback_rejected";
        resolveAuthorization(false);
        return;
      }
      authorizedToken = snapshot.token;
      resolveAuthorization(true);
    });
    page.on("response", response => { if (response.request() === allowedRequest) postResponse = response; });
    const routeGuard = async route => {
      const request = route.request();
      let protectedPost = request.isNavigationRequest();
      try { protectedPost ||= new URL(request.url()).origin === "https://www.reddit.com"; } catch { protectedPost = true; }
      if (request.method() !== "POST" || !protectedPost) return route.fallback();
      const approved = [credentialRequests, loginAuxiliaryRequests, loginCaptchaRequests]
        .map(requests => requests.get(page)).find(approval => approval?.request === request);
      if (approved) {
        try {
          budget?.check();
          if (approved.consumed || approved.budget !== budget) return route.abort("blockedbyclient");
          approved.consumed = true;
          return route.fallback();
        } catch { return route.abort("blockedbyclient"); }
      }
      postCount++;
      diagnostic.stage = "native_post";
      diagnostic.postAttempts = postCount;
      let valid = false;
      try {
        check();
        const data = request.postData();
        const values = typeof data === "string" && data.length <= 16384 ? [...new URLSearchParams(data)] : [];
        const hasAuthorization = await Promise.race([authorized, loginSleep(Math.min(1000, Math.max(1, deadline - Date.now()))).then(() => false)]);
        check();
        valid = postCount === 1 && request.isNavigationRequest() && request.frame() === page.mainFrame() &&
          request.url() === challenge.formAction && values.length === 1 && values[0][0] === "g-recaptcha-response" &&
          hasAuthorization && values[0][1] === authorizedToken;
      } catch { /* Provider details and form content never enter logs. */ }
      if (!valid || invalidPost) {
        if (!invalidPost) postFailureReason = postCount > 1 ? "post_repeated" : "post_rejected";
        invalidPost = true; return route.abort("blockedbyclient");
      }
      postAllowed = true;
      allowedRequest = request;
      return route.fallback();
    };
    await page.route("**/*", routeGuard);
    if (!await page.evaluate(formGuard, {
      expectedSitekey: challenge.sitekey, expectedWebsiteURL: challenge.websiteURL,
      expectedFormAction: challenge.formAction, expectedBinding: formBinding, nativeFence,
    })) fail("fence_unsupported");
    let navigationDone = false;
    let navigationResponse;
    let navigationFailed = false;
    // Attach both outcomes before clicking; no unhandled rejected wait on failure.
    void page.waitForNavigation({ waitUntil: "domcontentloaded", timeout: Math.max(1, deadline - Date.now()) }).then(response => {
      navigationDone = true; navigationResponse = response;
    }, () => { navigationFailed = true; });
    const settled = () => { check(); if (invalidPost) fail(postFailureReason); if (navigationFailed) fail("navigation_failed"); return navigationDone; };
    await solveRedditNativeWidget(page, challenge, { ownerMatches: formMatches,
      receiptStarted: () => postCount > 0, completed: settled, apiKey, timeoutMs, deadline, diagnostic });
    if (postCount !== 1 || !postAllowed || !navigationResponse || !postResponse || postResponse.request().method() !== "POST" ||
        postResponse.request().url() !== challenge.formAction) fail("native_receipt_missing");
      console.log(JSON.stringify({ event: "reddit_prelogin_native_submitted", ...diagnostic, status: postResponse.status(), navigationStatus: navigationResponse.status() }));
      return postResponse.status() >= 400 ? postResponse.status() : navigationResponse.status();
  } catch (error) {
    nativeLog("reddit_prelogin_native_failed", diagnostic, nativeFailureReason(error, diagnostic.stage, budget));
    throw error;
  } finally {
    await formBinding?.dispose();
  }
}
