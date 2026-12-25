import { icon, logo } from "./icons.ts";
// Static local UI. Dynamic values use textContent or explicit HTML escaping.
export const layout = `
<a class="skip-link" href="#main">Skip to node status</a>
<header id="top">
 <button id="menuToggle" aria-label="Toggle navigation" class="iconbtn">${icon('menu')}</button>
    <span class="brand">
      <svg class="brand-mark" viewBox="0 0 64 64" aria-hidden="true"><g stroke="currentColor" stroke-width="4.5" stroke-linecap="round"><path d="M12 32 54 10M12 32 54 54" opacity=".4"/><path d="M12 32 54 21M12 32 54 43" opacity=".65"/></g><path d="M12 32h42" stroke="#f0382b" stroke-width="7" stroke-linecap="round"/><circle cx="12" cy="32" r="7" fill="#f0382b"/></svg>
      <span class="brand-name">SCARLETT</span><span class="brand-tag">Node</span>
    </span>
 <span class="divider"></span>
 <div class="flex"><span id="status-dot" class="status-dot" aria-hidden="true"></span><h1 id="status">Checking node</h1></div>
 <span class="heartbeat muted small" id="heartbeat"></span><div class="fill"></div>
 <button data-page="activity" id="jobs" class="jobs"></button>
 <div class="actions"><button id="start">Start node</button><button id="pause">Pause</button><button id="resume">Resume</button><button id="stop" class="quiet">Stop</button></div>
 <button id="dashboard" class="iconbtn" aria-label="Open dashboard" title="Open dashboard">${icon('arrow',18)}</button>
</header>
<aside id="rail" aria-label="Node navigation">
<nav aria-label="Services">
 <button data-page="all" class="nav current">${icon("users",17)}All accounts<span class="num" id="all-count"></span></button>
 <button data-page="reddit_read" class="nav">${logo("r",17)}Reddit<span class="num" id="reddit_read-count"></span></button>
 <button data-page="x_read" class="nav">${logo("x",16)}X (Twitter)<span class="num" id="x_read-count"></span></button>
 <button data-page="web" class="nav">${icon("globe",17)}Web pages<span class="num" id="web-state"></span></button>
</nav>
<div class="railsep"></div>
<nav aria-label="Operations">
 <button data-page="routes" class="nav">${icon("route",17)}Proxies</button>
 <button data-page="activity" class="nav">${icon("activity",17)}Activity</button>
 <button data-page="settings" class="nav">${icon("settings",17)}Settings</button>
</nav>
<div class="cap"><div class="caption">Active jobs</div><div id="capacity"></div></div>
</aside>
<main id="main" tabindex="-1">
  <p id="notice" role="status" aria-live="polite" hidden></p>
  <section id="updated-banner" class="updated-banner" aria-labelledby="updated-title" hidden><div class="updated-copy"><h2 id="updated-title"></h2><ul id="updated-highlights" class="update-highlights"></ul><div class="actions"><button id="updated-notes" type="button" class="quiet">See what's new ↗</button><button id="updated-automatic" type="button" class="quiet" hidden>Turn on automatic updates</button></div></div><button id="updated-dismiss" type="button" class="quiet dismiss" aria-label="Dismiss update notice">✕</button></section>
  <section id="update-failure" class="relay-banner danger" aria-labelledby="failure-title" hidden><div><h2 id="failure-title"></h2><p id="failure-detail"></p></div><div class="actions"><button id="failure-retry" type="button" hidden>Try again</button><button id="failure-download" type="button">Download manually ↗</button><button id="failure-dismiss" type="button" class="quiet">Dismiss</button></div></section>
 <p id="runtime-note" class="callout warn" hidden></p>
  <section id="relay-banner" class="relay-banner" aria-labelledby="relay-heading" hidden><div><h2 id="relay-heading">Keyed relay is paused on this node</h2><p id="relay-detail" tabindex="-1"></p><p id="relay-confirm-detail" hidden>Resume only after the operator confirms the verifier has been checked. The node keeps running, its current work continues, and relay resumes at the next status update.</p></div><div class="actions"><button id="relay-resume" type="button">Resume relay</button><button id="relay-cancel" type="button" class="secondary" aria-describedby="relay-confirm-detail" hidden>Keep paused</button><button id="relay-confirm" type="button" aria-describedby="relay-confirm-detail" hidden>Confirm resume</button></div></section>
  <section id="pair-section" class="panel pairing" aria-labelledby="pair-heading">
    <div class="section-head"><div><h2 id="pair-heading">Pair with Scarlett</h2><p class="section-description">Link this device to your network account</p></div><button id="setup" class="quiet">Open setup ↗</button></div>
    <p>Sign in, redeem your invite and bind your wallet in your browser. Then paste the one-time pairing code here</p>
    <form id="pair-form" class="inline-form"><label>Pairing code<input id="pair-code" type="password" autocomplete="off" spellcheck="false" maxlength="64" required></label><button type="submit">Pair node</button></form>
  </section>
 <section id="account-view" class="view" data-view="accounts">
  <div class="spread heading"><h2 id="accounts-heading" tabindex="-1">Accounts</h2><div class="actions">
    <button class="btn" id="pick-import">${icon("upload")}Import files</button><button class="btn primary" id="add-account">${icon("plus")}Add account</button>
  </div></div>
  <div class="filters spread">
   <div class="tabs"><button class="tab on" data-filter="all">All<span id="filter-all"></span></button><button class="tab" data-filter="attention">Needs attention<span id="filter-attention"></span></button><button class="tab" data-filter="warm">Warm-up<span id="filter-warm"></span></button></div>
   <label class="find">${icon("search",15)}<input type="search" aria-label="Search accounts by name, ID or route" id="query" placeholder="Search accounts" autocomplete="off"><kbd>/</kbd></label>
  </div>
  <div id="workspace">
   <div id="results">
     <div id="scrollList" class="scroller">
      <table aria-label="Accounts" class="list"><thead><tr>${["Account","ID","Status","Last read","Route"].map((name,i)=>`<th scope="col"><button data-sort="${i}">${name}</button></th>`).join("")}<th aria-label="Details"></th></tr></thead><tbody id="accounts"></tbody></table>
      <p id="accounts-empty" class="empty-state" hidden></p><p id="no-results" class="empty-state" hidden>No matching accounts</p>
     </div>
     <div id="draining"></div><div class="spread tablefoot"><span id="account-note"></span><span class="line">${icon("lock",13)}Credentials stay on this device</span></div>
   </div>
   <aside id="details" aria-label="Account details" hidden></aside>
  </div>
 </section>
 <section data-view="web" hidden class="page"><div class="inner">
 <div class="group"><h2>Web pages</h2><p>Web jobs run independently of your Reddit and X accounts.</p>
 <div id="web-usage"></div>
  <div class="metrics" role="group" aria-label="Web page activity">
    <div class="metric"><span class="metric-label">Web pages</span><strong id="metric-web" class="metric-word">—</strong><span id="metric-web-note" class="metric-note">Checking node status</span></div>
    <div class="metric"><span class="metric-label">Available web slots</span><strong id="metric-web-capacity">—</strong><span class="metric-note">Ready for new work</span></div>
    <div class="metric"><span class="metric-label">Web pages served</span><strong id="metric-web-served">—</strong><span id="metric-web-served-note" class="metric-note">Checking local history</span></div>
    <div class="metric"><span class="metric-label">Hidden browser</span><strong id="metric-browser" class="metric-word">—</strong><span id="metric-browser-note" class="metric-note">Checking node status</span></div>
  </div>
 </div><div class="group"><h3>Serving preferences</h3>
          <div class="subsection"><label class="check"><input id="serve-web" type="checkbox" role="switch" disabled>Serve web pages</label><p class="muted">Allow this node to load public pages.</p><p id="web-note" class="muted" role="status" hidden></p></div>
 <form id="web-form"><div class="form-grid"><label>Web pages at once<select id="web-concurrency"><option value="0">Auto (recommended)</option><option value="2">2</option><option value="4">4</option><option value="8">8</option><option value="12">12</option><option value="16">16</option></select></label><label>Browser pages at once<select id="web-browser-concurrency"><option value="0">Auto (recommended)</option><option value="1">1</option><option value="2">2</option><option value="3">3</option><option value="4">4</option></select></label></div><p class="muted">Auto adjusts to your connection. Hidden browser pages count toward the web limit. On Auto, the browser loads 1 or 2 pages at a time based on available memory. Stop and start the node to apply new limits.</p>
 <div class="actions space"><button id="web-preset" type="button" class="btn" hidden>Use 8 web slots, including 4 browser pages</button>
 <button id="save-web" type="submit">Save web limits</button></div></form></div>
 <div class="group spread"><h3 id="web-route">Web connection</h3><button id="edit-web" class="btn">Configure proxy</button></div>
 </div></section>
 <section data-view="routes" class="page" hidden><div class="inner">
 <div class="group"><div class="spread"><h2>Proxy settings</h2><button id="reload-routes" class="btn">${icon("reset",14)}Refresh</button></div>
 <p class="gap">Choose Webshare, Decodo or both for each source</p>
 <p class="space small" id="route-status" role="status"></p>
 <div id="route-shared" class="callout space warn" hidden><div class="spread wrap"><span id="route-shared-note"></span><button class="btn" id="review-routes">Review shared routes</button></div></div>
 <div id="route-current" hidden class="callout space"></div></div><div id="route-boards"></div>
 </div></section>
 <section data-view="activity" class="page" hidden><div class="inner">
 <div class="group"><h2>Activity</h2><p id="work" class="muted"></p><p id="x-proofs" hidden></p>
  <div class="metrics" role="group" aria-label="Local node activity">
    <div class="metric"><span class="metric-label">Saved network accounts</span><strong id="metric-accounts">—</strong><span class="metric-note">X and Reddit on this device</span></div>
    <div class="metric"><span class="metric-label">Available network slots</span><strong id="metric-capacity">—</strong><span class="metric-note">Ready for new work</span></div>
    <div class="metric"><span class="metric-label">Jobs in flight</span><strong id="metric-jobs">—</strong><span class="metric-note">Currently running</span></div>
    <div class="metric"><span class="metric-label">Awaiting reconciliation</span><strong id="metric-pending">—</strong><span class="metric-note">Pending confirmation</span></div>
  </div>
  <div class="metrics metrics-pair" role="group" aria-label="Connection to Scarlett">
    <div class="metric"><span class="metric-label">Last heartbeat</span><strong id="metric-heartbeat" class="metric-word">—</strong><span id="metric-heartbeat-note" class="metric-note">Checking node status</span></div>
    <div class="metric"><span class="metric-label">Missed jobs</span><strong id="metric-missed" class="metric-word">—</strong><span id="metric-missed-note" class="metric-note">Checking node status</span></div>
  </div>
 <p id="search-summary" class="section-description" hidden></p></div>
    <section aria-labelledby="diagnostics-heading">
      <details id="diagnostics-panel" open class="panel disclosure">
        <summary aria-label="Local request measurements"><span><h2 id="diagnostics-heading" tabindex="-1">Local request measurements</h2><span class="section-description">Recent timings and attempt history</span></span></summary>
        <div class="disclosure-body"><p id="diagnostics-note" class="muted">Checking local measurements</p><p id="diagnostics-capacity" class="muted"></p><details class="measurement-help"><summary>How to read these measurements</summary><p class="muted">Recent attempts stay on this device for 24 hours, up to 200 attempts. Times use local monotonic clocks. Helper clocks start separately for each page; spans can overlap. Handshake milestones can include protocol setup and verifier admission, and first-response timing includes transport through the proof path. Unclassified time means it has not been assigned to a measured phase</p></details><div id="diagnostics-history"></div></div>
      </details>
    </section>
 </div></section>
 <section data-view="settings" class="page" hidden><div class="inner">
    <section aria-labelledby="local-api-heading" hidden>
      <details id="local-api-panel" class="panel disclosure">
        <summary aria-label="Local model API"><span><h2 id="local-api-heading">Local model API</h2><span class="section-description">Use Codex and Claude from your tools</span></span><span id="api-summary" class="summary-state">Checking</span></summary>
        <div class="disclosure-body">
          <p>Connect your tools using an OpenAI-compatible API. Stop network jobs before starting the local API</p>
          <p id="api-status" class="muted"></p>
          <div class="form-grid"><label>Local port<input id="api-port" type="number" min="1024" max="65535" value="8088"></label><label>Claude billing<select id="claude-mode"><option value="subscription">Claude subscription</option><option value="api_key">Anthropic API key · separate usage billing</option></select></label></div>
          <div class="subsection"><h3>Connect Claude</h3><p>Your browser handles subscription login. Claude keeps this app’s credentials on this device</p><p id="claude-status" class="muted"></p><div class="actions"><button id="claude-connect" type="button">Connect Claude subscription</button><button id="claude-cancel" type="button" class="quiet" hidden>Cancel Claude login</button><button id="claude-disconnect" type="button" class="quiet">Disconnect Claude</button></div></div>
          <label id="claude-key-label" hidden>Anthropic API key<input id="claude-key" type="password" autocomplete="off" spellcheck="false" maxlength="512"></label><p class="muted">Subscription mode uses your connected claude.ai account. API key mode bills Anthropic API usage separately; the key is cleared when the service stops. Stop the local API before changing billing mode</p>
          <div class="actions"><button id="api-start" type="button">Start local API</button><button id="api-stop" type="button" class="quiet">Stop local API</button><button id="api-show-key" type="button" class="quiet">Show local API key</button><button id="api-hide-key" type="button" class="quiet" hidden>Hide key</button></div><label id="api-key-label" hidden>Local API key<input id="api-key" type="password" readonly autocomplete="off" spellcheck="false"></label><p class="muted">Use the address above as your base URL and this private key as the bearer token. Restart the local API after adding Codex accounts</p>
        </div>
      </details>
    </section>
    <section aria-labelledby="preferences-heading">
      <details id="preferences-panel" open class="panel disclosure">
        <summary aria-label="Device settings"><span><h2 id="preferences-heading">Device settings</h2><span class="section-description">Job limits, startup and updates</span></span></summary>
        <div class="disclosure-body">
          <form id="preferences-form"><div class="form-grid limits"><label>Maximum simultaneous X and Reddit jobs<input id="x-concurrency" type="number" min="1" max="32" value="2" required></label><label hidden>Saved local API port<input id="saved-api-port" type="number" min="1024" max="65535" required></label></div><p class="muted">Each verified X or Reddit account runs one job at a time. The total is limited by ready accounts and this setting. Changes apply after you stop and start the node. Accepted jobs finish before it stops</p><label class="check"><input id="background" type="checkbox">Keep running when the window closes</label><p class="muted">When off, closing the window drains accepted jobs and quits Scarlett. When on, use the menu bar or tray to reopen or quit</p><button type="submit">Save device preferences</button></form>
          <div class="subsection"><label class="check"><input id="autostart" type="checkbox" disabled>Open Scarlett when I log in</label><p class="muted">If the node was running when Scarlett closed, it starts again when Scarlett opens. Stop it to keep it stopped</p></div>
          <div class="subsection" role="radiogroup" aria-labelledby="updates-heading"><h3 id="updates-heading">Updates</h3><label class="check"><input id="update-mode-notify" name="update-mode" type="radio" value="notify" disabled>Notify me when an update is available</label><label class="check"><input id="update-mode-automatic" name="update-mode" type="radio" value="automatic" disabled>Install updates automatically</label><p class="muted">Scarlett downloads and checks each update, waits for accepted jobs to finish, installs it and restarts the node. Required updates install as soon as they are ready</p><p id="update-summary" class="muted" role="status">Checking for updates</p><div class="actions"><button id="update-check" type="button" class="quiet">Check for updates</button><button id="update-changelog" type="button" class="quiet">Changelog ↗</button></div></div>
        </div>
      </details>
    </section>
 <div class="spread group"><button id="settings" class="quiet header-link">Manage node access ↗</button><button id="quit" class="quiet header-link">Quit Scarlett</button></div>
 </div></section>
  <aside id="update-toast" class="update-toast" aria-labelledby="update-text" hidden><div><p id="update-text" class="update-title"></p><p id="update-detail" class="update-detail"></p><ul id="update-highlights" class="update-highlights"></ul></div><div id="update-actions" class="actions"></div></aside>
</main>
<dialog id="connect-dialog" aria-labelledby="connect-heading">
 <div class="spread dialoghead"><h2 id="connect-heading">Add account</h2><button class="iconbtn" id="close-connect" aria-label="Close">${icon("close")}</button></div>
 <div class="dialogbody">
 <div id="connect-feedback" role="status" hidden></div>
    <details id="connect-accounts" class="connect-details" open>
      <summary aria-label="Add account">Add account</summary>
      <div class="account-forms">
        <details id="x-login-panel" class="connection">
          <summary aria-label="Sign in to X"><span class="provider-mark" aria-hidden="true">${logo("x")}</span><span>Sign in to X<span class="method-note">Use the browser on this device</span></span></summary>
          <div class="connection-body x-browser-login">
            <form id="x-login-form">
              <p>Sign in through the browser on this device, then enter any verification code here. Passwords and codes are used only for this login</p>
              <label>Local account ID for X login<input id="x-login-id" autocomplete="off" pattern="[a-z0-9_-]{1,32}" maxlength="32" required></label><p class="route-hint" id="x-login-hint"></p><input id="x-login-capacity" type="hidden" value="1">
              <label class="check"><input id="x-login-reconnect" type="checkbox">Replace the session for an existing local account</label>
              <label>X username<input id="x-login-username" autocomplete="username" maxlength="64" required></label>
              <label>Password<input id="x-login-password" type="password" autocomplete="current-password" maxlength="1024" required></label>
              <div class="actions"><button id="x-login-start" type="submit">Sign in to X</button><button id="x-login-cancel" type="button" class="quiet" hidden>Cancel X login</button></div><p id="x-login-note" role="status" class="muted"></p>
            </form>
            <form id="x-challenge-form" hidden><h3>Verify your X login</h3><label>Verification code<input id="x-login-code" type="password" autocomplete="one-time-code" maxlength="128" required></label><button id="x-login-continue" type="submit">Continue login</button></form>
          </div>
        </details>
        <details id="codex-panel" class="connection" hidden>
          <summary aria-label="Connect Codex"><span class="provider-mark" aria-hidden="true">C</span><span>Connect Codex<span class="method-note">Sign in with your ChatGPT account</span></span></summary>
          <form id="codex-form" class="connection-body"><p>Scarlett creates a private profile on this device for each account</p><div class="actions"><button type="submit">Connect Codex</button><button id="cancel-login" type="button" class="quiet" hidden>Cancel login</button></div><p id="codex-note" class="muted"></p></form>
        </details>
        <details id="x-import-panel" class="connection">
          <summary aria-label="Import an X session"><span class="provider-mark" aria-hidden="true">${logo("x")}</span><span>Import an X session<span class="method-note">Use an existing browser profile or cookies</span></span></summary>
          <form id="x-form">
            <div id="x-reimport" class="reimport" hidden><strong id="x-reimport-title"></strong><p>Choose a browser profile signed in to this X account, or paste its two cookies. The account keeps its ID and job limit.</p><button id="x-reimport-cancel" type="button" class="quiet">Cancel re-import</button></div>
            <label>Local X account ID<input id="x-id" autocomplete="off" pattern="[a-z0-9_-]{1,32}" maxlength="32" placeholder="personal-x" required></label><p class="route-hint" id="x-hint"></p><input id="x-capacity" type="hidden" value="1">
            <label>Browser profile<select id="x-profile" disabled><option value="">Loading browser profiles</option></select></label>
            <label class="check"><input id="x-consent" type="checkbox">Import only X session cookies from this profile</label><button id="x-import" type="button" disabled>Import X account</button>
            <p class="muted">Close the selected browser before importing. The OS may ask for permission; protected stores can use cookie paste</p>
            <div class="form-divider"><span>Or paste session cookies</span></div>
            <label>auth_token<input id="x-token" type="password" autocomplete="off" spellcheck="false" maxlength="64" required></label>
            <label>ct0<input id="x-ct0" type="password" autocomplete="off" spellcheck="false" maxlength="160" required></label><button type="submit">Connect X</button>
            <label id="x-aged-row" class="check"><input id="x-aged" type="checkbox">Pre-aged X account · skip new-account warm-up</label><p id="x-import-note" class="muted"></p>
          </form>
        </details>
        <details id="reddit-panel" class="connection">
          <summary aria-label="Sign in to Reddit"><span class="provider-mark" aria-hidden="true">${logo("r")}</span><span>Sign in to Reddit<span class="method-note">Open Chrome through your proxy or paste a saved session</span></span></summary>
          <form id="reddit-form" class="connection-body">
            <div id="reddit-reconnect" class="reimport" hidden><strong id="reddit-reconnect-title"></strong><p>Sign in to the same Reddit account to keep its route, local ID and job limit.</p><button id="reddit-reconnect-cancel" type="button" class="quiet">Cancel reconnect</button></div>
            <label>Local Reddit account ID<input id="reddit-id" autocomplete="off" pattern="[a-z0-9_-]{1,32}" maxlength="32" placeholder="r01" required></label><p class="route-hint" id="reddit-hint"></p><input id="reddit-capacity" type="hidden" value="1">
            <div class="actions">
              <button id="reddit-window-start" type="button" class="btn primary">Sign in with Chrome</button>
              <button id="reddit-window-finish" type="button" class="btn primary" hidden>Finish sign-in</button>
              <button id="reddit-window-cancel" type="button" class="btn" hidden>Cancel sign-in</button>
            </div>
            <p class="muted" id="reddit-window-note" role="status"></p>
            <details id="reddit-paste"><summary>Paste a saved Reddit session</summary>
            <label>Reddit session JSON<textarea id="reddit-session" rows="6" autocomplete="off" spellcheck="false" maxlength="65536" required></textarea></label>
            <button type="submit">Connect Reddit</button><p class="muted">Paste the saved session JSON. A proxy saved in the session takes priority over the Reddit default</p></details>
          </form>
        </details>
        <details id="reddit-login-panel" class="connection">
          <summary aria-label="Sign in to Reddit with a password"><span class="provider-mark" aria-hidden="true">${logo("r")}</span><span>Sign in to Reddit with a password<span class="method-note">Persistent browser sign-in through each account's sticky proxy</span></span></summary>
          <div class="connection-body">
            <form id="reddit-login-form">
              <label>Local account ID for Reddit login<input id="reddit-login-id" autocomplete="off" pattern="[a-z0-9_-]{1,32}" maxlength="32" placeholder="r01" required></label>
              <label class="check"><input id="reddit-login-reconnect" type="checkbox">Replace the session for an existing local Reddit account</label>
              <label>Reddit username<input id="reddit-login-username" autocomplete="username" maxlength="64" required></label>
              <label>Password<input id="reddit-login-password" type="password" autocomplete="current-password" maxlength="1024" required></label>
              <div class="actions"><button id="reddit-login-start" type="submit">Sign in to Reddit</button><button id="reddit-login-cancel" type="button" class="quiet" hidden>Cancel Reddit login</button></div><p id="reddit-login-note" role="status" class="muted"></p>
            </form>
            <form id="reddit-challenge-form" hidden><h3>Complete Reddit challenge</h3><label>2FA code (leave blank after solving a browser challenge)<input id="reddit-login-code" type="password" autocomplete="one-time-code" maxlength="128"></label><button id="reddit-login-continue" type="submit">Continue Reddit login</button></form>
          </div>
        </details>
        <details id="reddit-batch-panel" class="connection">
          <summary aria-label="Reddit login batch"><span class="provider-mark" aria-hidden="true">${logo("r")}</span><span>Reddit login batch<span class="method-note">Sign in selected Reddit accounts strictly one at a time (up to 100)</span></span></summary>
          <div class="connection-body">
            <form id="reddit-batch-select-form">
              <label>Selected Reddit account IDs (comma or space separated, up to 100)<input id="reddit-batch-ids" autocomplete="off" placeholder="r01, r02, r03" required></label>
              <div class="actions"><button id="reddit-batch-start" type="submit">Start batch</button><button id="reddit-batch-resume" type="button" class="quiet">Resume batch</button><button id="reddit-batch-cancel" type="button" class="quiet">Cancel batch</button></div>
            </form>
            <p id="reddit-batch-note" role="status" class="muted"></p>
            <form id="reddit-batch-step-form" hidden>
              <h3 id="reddit-batch-current-title">Next Reddit account</h3>
              <label>Reddit username<input id="reddit-batch-username" autocomplete="username" maxlength="64" required></label>
              <label>Password<input id="reddit-batch-password" type="password" autocomplete="current-password" maxlength="1024" required></label>
              <button id="reddit-batch-step-submit" type="submit">Sign in current account</button>
            </form>
            <form id="reddit-batch-challenge-form" hidden>
              <h3>Complete current Reddit challenge</h3>
              <label>2FA code (leave blank after solving a browser challenge)<input id="reddit-batch-code" type="password" autocomplete="one-time-code" maxlength="128"></label>
              <button id="reddit-batch-continue" type="submit">Continue current account</button>
            </form>
            <ul id="reddit-batch-list" class="muted"></ul>
          </div>
        </details>
      </div>
      <p class="muted setup-note">Each X or Reddit account runs one job at a time. Set the limit per service in Settings</p>
    </details>
 </div></dialog>
<dialog id="proxy-dialog" aria-labelledby="proxy-title">
 <div class="spread dialoghead"><h2 id="proxy-title">Connection</h2><button class="iconbtn" id="proxy-close" aria-label="Close">${icon("close")}</button></div>
 <form class="dialogbody" id="proxy-form">
 <label class="field">Provider<select id="route-type">
   <option value="webshare">Webshare</option><option value="decodo">Decodo</option>
   <option value="both">Webshare + Decodo</option><option id="custom-proxy" value="custom">Custom HTTP proxy</option>
   <option value="direct">Direct connection</option>
 </select></label>
 <p id="proxy-help" class="small"></p>
 <div id="webshare-fields" class="gateway-fields">
  <label class="line" id="keep-webshare-label"><input id="keep-webshare" type="checkbox">Use saved Webshare connection</label>
  <label class="field" id="endpoint-label"><span id="endpoint-title">Webshare URL</span><input type="password" id="endpoint" autocomplete="off" spellcheck="false" required maxlength="4096" placeholder="http://username:password@p.webshare.io:80"></label>
  <label class="field" id="region-label">Webshare location<select id="region"><option value="keep">As supplied in the URL</option><option value="gb">United Kingdom (GB)</option></select></label>
 </div>
 <div id="decodo-fields" class="gateway-fields">
  <label class="line" id="keep-decodo-label"><input id="keep-decodo" type="checkbox">Use saved Decodo connection</label>
  <label class="field" id="decodo-label">Decodo URL<input type="password" id="decodo-endpoint" autocomplete="off" spellcheck="false" required maxlength="4096" placeholder="http://user-name:password@gate.decodo.com:7000"></label>
 </div>
 <div class="callout space" id="proxy-feedback" role="status">Preview the change before saving.</div>
 <div class="actions space"><button id="proxy-preview" class="btn" type="submit">Preview</button><button type="button" class="btn primary" id="proxy-save" disabled>Save route</button></div>
 </form>
</dialog>
<dialog id="import-dialog" class="wide" aria-labelledby="import-title">
 <div class="spread dialoghead"><h2 id="import-title">Import accounts</h2><button class="iconbtn" id="import-close" aria-label="Close">${icon("close")}</button></div>
 <div class="dialogbody">
 <div id="import-help"><p>Choose up to 64 private JSON files, one saved X or Reddit session per file. The node verifies each identity before saving. New X accounts start in warm-up.</p>
 <p class="space small">X files need auth_token and ct0. Reddit files need a token and any associated cookies. On Mac, use private files (0600).</p></div>
 <p id="repair-help" hidden>Only copies of r01’s Webshare route are listed. Scarlett checks each identity through its proposed route before saving it. A route change can prompt Reddit to ask for sign-in again.</p>
 <div class="space" id="import-summary" role="status"></div>
 <div class="space scroller"><table class="batch" aria-labelledby="import-title"><thead><tr><th id="batch-first">File</th><th>Service</th><th id="batch-before">ID</th><th id="batch-after">Route</th><th>Review</th></tr></thead><tbody id="import-rows"></tbody></table></div>
 </div><div class="dialogfoot actions"><button class="btn" id="choose-files">Choose files</button><button id="import-start" class="btn primary" disabled>Connect selected</button><button id="import-cancel" class="btn" hidden>Stop after this file</button></div>
</dialog>
<dialog id="remove-account-dialog" aria-labelledby="remove-account-heading" aria-describedby="remove-account-detail"><h2 id="remove-account-heading"></h2><p id="remove-account-detail">This account will stop receiving new work when the node picks up the change. Accepted jobs keep their original account and finish. Saved credentials remain on this device.</p><div class="actions"><button id="remove-account-cancel" type="button" class="secondary">Keep account</button><button id="remove-account-confirm" type="button">Remove account</button></div></dialog>`;

// Reveal controls before a recovery flow moves keyboard focus inside them.
export function revealControl(element: HTMLElement): void {
  for (let parent = element.parentElement; parent; parent = parent.parentElement) {
    if (parent instanceof HTMLDetailsElement) parent.open = true;
  }
}
