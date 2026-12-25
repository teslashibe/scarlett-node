// Static local UI only. Runtime and provider text is inserted with textContent.
export const layout = `
<a class="skip-link" href="#main">Skip to node status</a>
<header class="site-header">
  <div class="header-inner">
    <span class="brand">
      <svg class="brand-mark" viewBox="0 0 64 64" aria-hidden="true"><g stroke="currentColor" stroke-width="4.5" stroke-linecap="round"><path d="M12 32 54 10M12 32 54 54" opacity=".4"/><path d="M12 32 54 21M12 32 54 43" opacity=".65"/></g><path d="M12 32h42" stroke="#f0382b" stroke-width="7" stroke-linecap="round"/><circle cx="12" cy="32" r="7" fill="#f0382b"/></svg>
      <span class="brand-name">SCARLETT</span><span class="brand-tag">Node</span>
    </span>
    <div class="actions"><button id="dashboard" class="quiet header-link">Open dashboard ↗</button><button id="quit" class="quiet header-link">Quit Scarlett</button></div>
  </div>
</header>
<main id="main" tabindex="-1">
  <p id="notice" role="status" aria-live="polite" hidden></p>
  <section id="updated-banner" class="updated-banner" aria-labelledby="updated-title" hidden><div class="updated-copy"><h2 id="updated-title"></h2><ul id="updated-highlights" class="update-highlights"></ul><div class="actions"><button id="updated-notes" type="button" class="quiet">See what's new ↗</button><button id="updated-automatic" type="button" class="quiet" hidden>Turn on automatic updates</button></div></div><button id="updated-dismiss" type="button" class="quiet dismiss" aria-label="Dismiss update notice">✕</button></section>
  <section id="update-failure" class="relay-banner danger" aria-labelledby="failure-title" hidden><div><h2 id="failure-title"></h2><p id="failure-detail"></p></div><div class="actions"><button id="failure-retry" type="button" hidden>Try again</button><button id="failure-download" type="button">Download manually ↗</button><button id="failure-dismiss" type="button" class="quiet">Dismiss</button></div></section>
  <section class="node-overview" aria-labelledby="status">
    <div class="overview-copy">
      <p class="eyebrow">THIS DEVICE</p>
      <div class="status-line"><span id="status-dot" class="status-dot" aria-hidden="true"></span><h1 id="status">Checking local runtime</h1></div>
      <p id="runtime-note">Connecting to the installed node</p>
      <p id="x-proofs" class="proof-chip" hidden></p>
    </div>
    <div class="node-controls"><div class="actions"><button id="start">Start node</button><button id="pause">Pause</button><button id="resume">Resume</button><button id="stop" class="quiet">Stop</button></div><p id="work" class="muted"></p></div>
  </section>
  <section id="relay-banner" class="relay-banner" aria-labelledby="relay-heading" hidden><div><h2 id="relay-heading">Keyed relay is paused on this node</h2><p id="relay-detail" tabindex="-1"></p><p id="relay-confirm-detail" hidden>Resume only after the operator confirms the verifier has been checked. The node keeps running, its current work continues, and relay resumes at the next status update.</p></div><div class="actions"><button id="relay-resume" type="button">Resume relay</button><button id="relay-cancel" type="button" class="secondary" aria-describedby="relay-confirm-detail" hidden>Keep paused</button><button id="relay-confirm" type="button" aria-describedby="relay-confirm-detail" hidden>Confirm resume</button></div></section>
  <div class="metrics" role="group" aria-label="Local node activity">
    <div class="metric"><span class="metric-label">Saved network accounts</span><strong id="metric-accounts">—</strong><span class="metric-note">X and Reddit on this device</span></div>
    <div class="metric"><span class="metric-label">Available network slots</span><strong id="metric-capacity">—</strong><span class="metric-note">Ready for new work</span></div>
    <div class="metric"><span class="metric-label">Jobs in flight</span><strong id="metric-jobs">—</strong><span class="metric-note">Currently running</span></div>
    <div class="metric"><span class="metric-label">Awaiting reconciliation</span><strong id="metric-pending">—</strong><span class="metric-note">Pending confirmation</span></div>
  </div>
  <div class="metrics" role="group" aria-label="Web page activity">
    <div class="metric"><span class="metric-label">Web pages</span><strong id="metric-web" class="metric-word">—</strong><span id="metric-web-note" class="metric-note">Checking node status</span></div>
    <div class="metric"><span class="metric-label">Available web slots</span><strong id="metric-web-capacity">—</strong><span class="metric-note">Ready for new work</span></div>
    <div class="metric"><span class="metric-label">Web pages served</span><strong id="metric-web-served">—</strong><span id="metric-web-served-note" class="metric-note">Checking local history</span></div>
    <div class="metric"><span class="metric-label">Hidden browser</span><strong id="metric-browser" class="metric-word">—</strong><span id="metric-browser-note" class="metric-note">Checking node status</span></div>
  </div>
  <div class="metrics metrics-pair" role="group" aria-label="Connection to Scarlett">
    <div class="metric"><span class="metric-label">Last heartbeat</span><strong id="metric-heartbeat" class="metric-word">—</strong><span id="metric-heartbeat-note" class="metric-note">Checking node status</span></div>
    <div class="metric"><span class="metric-label">Missed jobs</span><strong id="metric-missed" class="metric-word">—</strong><span id="metric-missed-note" class="metric-note">Checking node status</span></div>
  </div>
  <section id="pair-section" class="panel pairing" aria-labelledby="pair-heading">
    <div class="section-head"><div><h2 id="pair-heading">Pair with Scarlett</h2><p class="section-description">Link this device to your network account</p></div><button id="setup" class="quiet">Open setup ↗</button></div>
    <p>Sign in, redeem your invite and bind your wallet in your browser. Then paste the one-time pairing code here</p>
    <form id="pair-form" class="inline-form"><label>Pairing code<input id="pair-code" type="password" autocomplete="off" spellcheck="false" maxlength="64" required></label><button type="submit">Pair node</button></form>
  </section>
  <section class="panel accounts-panel" aria-labelledby="accounts-heading">
    <div class="section-head"><div><h2 id="accounts-heading" tabindex="-1">Connected accounts</h2><p class="section-description">Credentials stay on this device</p></div><span id="account-note" class="muted"></span></div>
    <p id="search-summary" class="section-description" hidden></p>
    <div id="accounts"></div>
    <p id="accounts-empty" class="empty-state" hidden>Connect an X or Reddit account to start serving work</p>
    <details id="connect-accounts" class="connect-details">
      <summary aria-label="Add account">Add account</summary>
      <div class="account-forms">
        <details id="x-login-panel" class="connection">
          <summary aria-label="Sign in to X"><span class="provider-mark" aria-hidden="true">X</span><span>Sign in to X<span class="method-note">Use the browser on this device</span></span></summary>
          <div class="connection-body x-browser-login">
            <form id="x-login-form">
              <p>Sign in through the browser on this device, then enter any verification code here. Passwords and codes are used only for this login</p>
              <label>Local account ID for X login<input id="x-login-id" autocomplete="off" pattern="[a-z0-9_-]{1,32}" maxlength="32" required></label><input id="x-login-capacity" type="hidden" value="1">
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
          <summary aria-label="Import an X session"><span class="provider-mark" aria-hidden="true">X</span><span>Import an X session<span class="method-note">Use an existing browser profile or cookies</span></span></summary>
          <form id="x-form">
            <div id="x-reimport" class="reimport" hidden><strong id="x-reimport-title"></strong><p>Choose a browser profile signed in to this X account, or paste its two cookies. The account keeps its ID and job limit.</p><button id="x-reimport-cancel" type="button" class="quiet">Cancel re-import</button></div>
            <label>Local X account ID<input id="x-id" autocomplete="off" pattern="[a-z0-9_-]{1,32}" maxlength="32" placeholder="personal-x" required></label><input id="x-capacity" type="hidden" value="1">
            <label>Browser profile<select id="x-profile" disabled><option value="">Loading browser profiles</option></select></label>
            <label class="check"><input id="x-consent" type="checkbox">Import only X session cookies from this profile</label><button id="x-import" type="button" disabled>Import X account</button>
            <p class="muted">Close the selected browser before importing. The OS may ask for permission; protected stores can use cookie paste</p>
            <div class="form-divider"><span>Or paste session cookies</span></div>
            <label>auth_token<input id="x-token" type="password" autocomplete="off" spellcheck="false" maxlength="64" required></label>
            <label>ct0<input id="x-ct0" type="password" autocomplete="off" spellcheck="false" maxlength="160" required></label><button type="submit">Connect X</button>
            <label id="x-aged-row" class="check"><input id="x-aged" type="checkbox">Pre-aged X account · skip new-account warm-up</label><p id="x-import-note" class="muted"></p>
          </form>
        </details>
        <details id="reddit-login-panel" class="connection">
          <summary aria-label="Sign in to Reddit"><span class="provider-mark" aria-hidden="true">R</span><span>Sign in to Reddit<span class="method-note">Persistent browser sign-in through each account's sticky proxy</span></span></summary>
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
          <summary aria-label="Reddit login batch"><span class="provider-mark" aria-hidden="true">R</span><span>Reddit login batch<span class="method-note">Sign in selected Reddit accounts strictly one at a time (up to 100)</span></span></summary>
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
        <details id="reddit-panel" class="connection">
          <summary aria-label="Connect a Reddit session"><span class="provider-mark" aria-hidden="true">R</span><span>Connect a Reddit session<span class="method-note">Use a saved token, cookies and sticky proxy</span></span></summary>
          <form id="reddit-form" class="connection-body">
            <div id="reddit-reconnect" class="reimport" hidden><strong id="reddit-reconnect-title"></strong><p>Paste a fresh session for this Reddit account. The account keeps its local ID and job limit.</p><button id="reddit-reconnect-cancel" type="button" class="quiet">Cancel reconnect</button></div>
            <label>Local Reddit account ID<input id="reddit-id" autocomplete="off" pattern="[a-z0-9_-]{1,32}" maxlength="32" placeholder="r01" required></label><input id="reddit-capacity" type="hidden" value="1">
            <label>Reddit session JSON<textarea id="reddit-session" rows="6" autocomplete="off" spellcheck="false" maxlength="65536" required></textarea></label>
            <button type="submit">Connect Reddit</button><p class="muted">Paste the saved session object with token, cookies and proxy. Credentials stay on this device</p>
          </form>
        </details>
      </div>
      <p class="muted setup-note">Each X or Reddit account runs one job at a time. Set the total across accounts in Device settings</p>
    </details>
  </section>
  <div class="settings-stack">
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
      <details id="preferences-panel" class="panel disclosure">
        <summary aria-label="Device settings"><span><h2 id="preferences-heading">Device settings</h2><span class="section-description">Web pages, job limits and startup preferences</span></span></summary>
        <div class="disclosure-body">
          <form id="preferences-form"><div class="form-grid limits"><label>Maximum simultaneous X and Reddit jobs<input id="x-concurrency" type="number" min="1" max="32" value="2" required></label><label>Web pages at once<select id="web-concurrency"><option value="0">Auto (recommended)</option><option value="2">2</option><option value="4">4</option><option value="8">8</option><option value="12">12</option><option value="16">16</option></select></label><label>Browser pages at once<select id="web-browser-concurrency"><option value="0">Auto (recommended)</option><option value="1">1</option><option value="2">2</option><option value="3">3</option><option value="4">4</option></select></label><label hidden>Saved local API port<input id="saved-api-port" type="number" min="1024" max="65535" required></label></div><p class="muted">Each verified X or Reddit account runs one job at a time. The total is limited by ready accounts and this setting. Web pages at once is how many pages this node loads together; Auto adjusts to your connection. Browser pages at once is how many of those can use the hidden browser, for pages behind bot checks; Auto picks 1 or 2 to suit this device's memory. Changes apply after you stop and start the node; accepted jobs finish before it stops</p><label class="check"><input id="background" type="checkbox">Keep running when the window closes</label><p class="muted">When off, closing the window drains accepted jobs and quits Scarlett. When on, use the menu bar or tray to reopen or quit</p><button type="submit">Save device preferences</button></form>
          <div class="subsection"><label class="check"><input id="serve-web" type="checkbox" role="switch" disabled>Serve web pages</label><p class="muted">Earns from web scraping jobs. Pages load in a hidden browser in the background</p><p id="web-note" class="muted" role="status" hidden></p></div>
          <div class="subsection"><label class="check"><input id="autostart" type="checkbox" disabled>Open Scarlett when I log in</label><p class="muted">If the node was running when Scarlett closed, it starts again when Scarlett opens. Stop it to keep it stopped</p></div>
          <div class="subsection" role="radiogroup" aria-labelledby="updates-heading"><h3 id="updates-heading">Updates</h3><label class="check"><input id="update-mode-notify" name="update-mode" type="radio" value="notify" disabled>Notify me when an update is available</label><label class="check"><input id="update-mode-automatic" name="update-mode" type="radio" value="automatic" disabled>Install updates automatically</label><p class="muted">Scarlett downloads and checks each update, waits for accepted jobs to finish, installs it and restarts the node. Required updates install as soon as they are ready</p><p id="update-summary" class="muted" role="status">Checking for updates</p><div class="actions"><button id="update-check" type="button" class="quiet">Check for updates</button><button id="update-changelog" type="button" class="quiet">Changelog ↗</button></div></div>
        </div>
      </details>
    </section>
    <section aria-labelledby="diagnostics-heading">
      <details id="diagnostics-panel" class="panel disclosure">
        <summary aria-label="Local request measurements"><span><h2 id="diagnostics-heading" tabindex="-1">Local request measurements</h2><span class="section-description">Recent timings and attempt history</span></span></summary>
        <div class="disclosure-body"><p id="diagnostics-note" class="muted">Checking local measurements</p><p id="diagnostics-capacity" class="muted"></p><details class="measurement-help"><summary>How to read these measurements</summary><p class="muted">Recent attempts stay on this device for 24 hours, up to 200 attempts. Times use local monotonic clocks. Helper clocks start separately for each page; spans can overlap. Handshake milestones can include protocol setup and verifier admission, and first-response timing includes transport through the proof path. Unclassified time means it has not been assigned to a measured phase</p></details><div id="diagnostics-history"></div></div>
      </details>
    </section>
  </div>
  <footer><span>Suppliers earn points only · local status does not confirm an award</span><button id="settings" class="quiet header-link">Manage node access ↗</button></footer>
  <aside id="update-toast" class="update-toast" aria-labelledby="update-text" hidden><div><p id="update-text" class="update-title"></p><p id="update-detail" class="update-detail"></p><ul id="update-highlights" class="update-highlights"></ul></div><div id="update-actions" class="actions"></div></aside>
</main>
<dialog id="remove-account-dialog" aria-labelledby="remove-account-heading" aria-describedby="remove-account-detail"><h2 id="remove-account-heading"></h2><p id="remove-account-detail">This account will stop receiving new work when the node picks up the change. Accepted jobs keep their original account and finish. Saved credentials remain on this device.</p><div class="actions"><button id="remove-account-cancel" type="button" class="secondary">Keep account</button><button id="remove-account-confirm" type="button">Remove account</button></div></dialog>`;

// Reveal controls before a recovery flow moves keyboard focus inside them.
export function revealControl(element: HTMLElement): void {
  for (let parent = element.parentElement; parent; parent = parent.parentElement) {
    if (parent instanceof HTMLDetailsElement) parent.open = true;
  }
}
