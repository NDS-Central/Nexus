"""
Offline tests for the web console's static files (app/static/app.js, index.html, the vendored icon font).
No server, no browser, no network, no database.

Two kinds of check:
  1. Text checks: things that must (or must never) appear in the page and its script, such as a status value
     reaching the page unescaped, a delete that does not ask first, or a dialog without a close control.
  2. Behaviour checks, when Node.js is installed: the script is loaded into a bare JavaScript context with a
     stand-in for the page, and its own functions are called with hostile input (a status that is markup, a
     validation error that is a list, an id that is not a number). Reported as SKIP without Node.js.

test_accessibility.py (needs a browser) covers what only a real page can show: focus, dialogs, axe-core.

Usage:  python test_frontend_static.py        Exit code: 0 = all passed, 1 = failures.
"""
import base64
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "app" / "static"
JS = (STATIC / "app.js").read_text(encoding="utf-8")
HTML = (STATIC / "index.html").read_text(encoding="utf-8")

FAILS = []


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def skip(name, why):
    print(f"SKIP  {name}  [{why}]")


def function_body(name):
    """The source of a top-level function in app.js, from its declaration to the next top-level declaration."""
    m = re.search(r"^(?:async )?function " + re.escape(name) + r"\(", JS, re.M)
    if not m:
        return ""
    nxt = re.search(r"^(?:async )?function |^// ={10,}|^const |^let ", JS[m.end():], re.M)
    return JS[m.start(): m.end() + (nxt.start() if nxt else len(JS))]


def test_escaping():
    check("C126: the job status is escaped before it reaches the table", "const statusText = escapeHtml(" in JS)
    check("C126: the run status is escaped before it reaches the table",
          "${escapeHtml(runStatus.toUpperCase())}" in JS and "${run.status.toUpperCase()}" not in JS)
    check("C126: no status is written with toUpperCase() straight into markup",
          not re.search(r">\$\{[a-zA-Z_.]*status[a-zA-Z_.]*\.toUpperCase\(\)\}<", JS))
    check("C71: the interval schedule label is escaped", "${escapeHtml(label)}</span>" in JS and "</i> ${label}</span>" not in JS)
    check("C71: an error message is escaped before it is inserted as markup",
          "${e.message || 'Video unavailable.'}" not in JS and "escapeHtml(e.message || 'Video unavailable.')" in JS)
    raw_ids = re.findall(r'on(?:click|change)="[A-Za-z]+\([^"`]*\$\{[A-Za-z_]+(?:\.[A-Za-z_]+)*\.id\}', JS)
    check("C71: no id from the server goes into an inline handler without intArg()", not raw_ids, "; ".join(raw_ids[:3]))
    raw_values = re.findall(r'value="\$\{[A-Za-z_]+\.id\}"', JS)
    check("C71: no id from the server goes into a value attribute without intArg()", not raw_values, "; ".join(raw_values[:3]))
    check("C71: counts from the server are passed through intArg()",
          "${c.job_count}" not in JS and "${item.job_count}" not in JS and "${q.active_running_count}" not in JS)
    check("F74 (kept): holiday_behavior and script_type are still escaped",
          "${escapeHtml(job.holiday_behavior)}" in JS and ">${escapeHtml(job.script_type)}<" in JS)


def test_session_and_identity():
    check("C32: the session token is not written to localStorage", "localStorage.setItem(" not in JS)
    check("C32: the session token is kept in sessionStorage", "sessionStorage.setItem('nexus_auth_token'" in JS)
    check("C32: a token left in localStorage by an older page is removed", "localStorage.removeItem('nexus_auth_token')" in JS)
    check("C68: nobody is an administrator before the server says so",
          not re.search(r"let currentUser = \{[^}]*role: 'admin'", JS) and "role: 'guest'" in JS)
    check("C68: the header does not show 'admin' before sign-in", '<span id="current-user-label">admin</span>' not in HTML)
    check("C68: a permission helper reads the list from /api/auth/me", re.search(r"function can\(permission\)", JS) is not None)
    for fn, perm in (("renderJobsTable", "manage_jobs"), ("renderJobsTable", "operate"), ("renderCredentialsTable", "reveal_credentials"),
                     ("renderCredentialsTable", "manage_credentials"), ("loadCustomersTab", "manage_customers"),
                     ("renderQueuesPanel", "manage_queues"), ("renderMaintenanceWindows", "manage_holidays"),
                     ("renderVariablesPanel", "manage_variables"), ("renderRunsTable", "operate")):
        check(f"C68: {fn} shows actions by permission ({perm})", f"can('{perm}')" in function_body(fn))
    check("C68: static buttons and forms name the permission they need", HTML.count("data-requires=") >= 15, str(HTML.count("data-requires=")))
    check("C32: timer requests are marked so they do not keep a session alive", "X-Nexus-Background" in JS and "idle_timeout_minutes" in JS)
    check("C32: the page signs out by itself after the idle time", "function checkIdleTimeout()" in JS and "setInterval(checkIdleTimeout" in JS)
    check("C127: ending a session empties every cached list",
          all(f"{name} = []" in function_body("resetClientState") for name in
              ("allJobs", "allRuns", "allCustomers", "allQueues", "allHolidays", "allMaintenanceWindows", "allCredentials", "allVariables")))
    check("C127: a refused token clears the screen, not only the token", "handleSessionEnded(" in function_body("apiFetch"))
    check("C127: sign-out tells the server, clears the page and reloads it",
          all(t in function_body("handleLogout") for t in ("/api/auth/logout", "resetClientState()", "window.location.reload()")))
    check("C127: a list that cannot be read is emptied, not kept", "if (!res.ok) return [];" in function_body("loadReferenceData"))


def test_errors_and_confirmation():
    bare_json = [ln.strip() for ln in JS.splitlines() if re.search(r"await \w+\.json\(\)", ln) and "clone()" not in ln]
    check("C128: no response is parsed with a bare .json() (a proxy's HTML error page must not throw)", not bare_json, "; ".join(bare_json[:3]))
    check("C128: one formatter handles string, list and object error details",
          "function formatErrorDetail(" in JS and "Array.isArray(detail)" in function_body("formatErrorDetail")
          and "detail.message" in function_body("formatErrorDetail"))
    check("C128: a network failure comes back as a failed response with a message", "res.networkError = true" in function_body("apiFetch"))
    check("C128: '[object Object]' can no longer be shown for err.detail", "(err.detail ||" not in JS and "(data.detail ||" not in JS)
    must_confirm_and_report = ["deleteJob", "deleteCustomer", "deleteQueue", "deleteVariable", "deleteMaintenanceWindow", "deleteHolidayDate",
                               "deleteSsoMapping", "deleteUser", "deleteCredential", "revokeApiKey", "rotateApiKey",
                               "toggleCustomerPause", "toggleQueuePause", "toggleMaintenanceWindow", "toggleJob", "clearHistory", "pruneRunsNow"]
    for fn in must_confirm_and_report:
        body = function_body(fn)
        check(f"C65/F77: {fn} asks first", "confirm(" in body, "no confirm()")
        check(f"C65/F77: {fn} reports a refusal", "!res.ok" in body or "res.ok" in body and "alert" in body, "response not checked")
    for fn in ("handleSaveVariable", "handleAddHolidayDate", "handleCreateQueue", "handleSaveCustomer", "handleCreateMaintenanceWindow",
               "handleCreateUser", "handleCreateSsoMapping", "handleCreateApiKey", "promptNewHolidayCalendar", "scanMissedJobs", "cancelRunById"):
        check(f"C128: {fn} reports a refusal", "alertError(" in function_body(fn))
    check("C65: switching sign-in enforcement off is confirmed and a failure is reported",
          "confirm(" in function_body("toggleStrictAuthMode") and "alertError(" in function_body("toggleStrictAuthMode"))
    check("C65: making someone an administrator is confirmed",
          "ADMINISTRATOR" in function_body("saveUserEdit") and "ADMINISTRATOR" in function_body("handleCreateUser"))
    check("C65: a failed revoke says the key still works", "still works" in function_body("revokeApiKey"))
    check("G70: pause and enable send the wanted state, not a blind toggle",
          "JSON.stringify({ paused: pause })" in function_body("toggleCustomerPause")
          and "JSON.stringify({ paused: pause })" in function_body("toggleQueuePause")
          and "JSON.stringify({ active: activate })" in function_body("toggleMaintenanceWindow"))
    for fn in ("handleSaveCustomer", "handleSaveVariable", "handleCreateQueue", "handleCreateMaintenanceWindow", "handleAddHolidayDate",
               "handleFormSubmit", "deleteJob", "restoreJobVersion"):
        check(f"C121: {fn} handles 'saved for approval' (202)", "notifyIfPendingApproval(" in function_body(fn))


def test_run_and_approval():
    run = function_body("executeTriggerJob")
    check("G27: a blackout or paused-folder refusal is recognised", "blackout_active" in run and "folder_paused" in run)
    check("G27: the override needs the permission and a reason", "can('override_blackout')" in run and "override_reason" in run and "prompt(" in run)
    check("C129: Run names the job and where it will run before starting", "jobTargetLabel(job)" in function_body("onRunButtonClick")
          and "confirm(" in function_body("onRunButtonClick"))
    check("C129: the job list is fetched without script text", "/api/jobs?summary=true" in function_body("loadJobs"))
    check("C129: the editor fetches the complete job", "/api/jobs/${intArg(jobId)}" in function_body("editJob"))
    check("C59: a save sends the version the editor loaded", "payload.expected_version = editingJobVersion" in function_body("handleFormSubmit"))
    check("C59: a 409 on save is explained and a reload offered", "res.status === 409" in function_body("handleFormSubmit"))
    render = function_body("renderFieldChanges")
    check("C125: a cut-off comparison is flagged to the reviewer", "line_diff_truncated" in JS and "cut off" in render and 'role="alert"' in render)
    check("C125: the complete before and after text is always available", "Complete before and after text" in render)
    check("C125: approval of a cut-off comparison needs an explicit confirmation",
          "change-read-all" in function_body("viewChangeRequest") and "review.truncated" in function_body("decideChangeRequest"))
    check("C130: ids are shown by name when the server sends one", "before_display" in render and "after_display" in render)
    check("G55: approval sends back the review token", "payload.review_token = review.token" in function_body("decideChangeRequest"))
    check("G55: a 409 on approval shows the request again", "res.status === 409" in function_body("decideChangeRequest")
          and "viewChangeRequest(reqId)" in function_body("decideChangeRequest"))
    check("C130: change requests can always be opened, not only from the pending banner",
          'id="btn-change-requests"' in HTML and 'data-action="openChangeRequests"' in HTML)
    check("C130: decided requests and the history of deleted jobs are reachable",
          "Decided requests" in function_body("openChangeRequests") and "/api/job-changes/deleted-jobs" in function_body("openDeletedJobs"))
    check("C130: a request shows what kind of object it changes", "object_type" in JS and "function changeObjectLabel(" in JS)


def test_secrets_and_audit():
    check("C70: a revealed secret is never put in an alert()", not re.search(r"alert\([^;]*\.secret", JS))
    check("C70: no secret is typed into a prompt()", not re.search(r"prompt\([^)]*(password|secret)", JS, re.I))
    check("C70: reveal asks for a reason and sends it", "JSON.stringify({ reason })" in function_body("handleRevealSecret"))
    m = re.search(r'<input[^>]*id="secret-reveal-value"[^>]*>', HTML)
    check("C70: the revealed value is shown in a masked, read-only field", bool(m) and 'type="password"' in m.group(0) and "readonly" in m.group(0))
    check("C70: the revealed value is wiped on close and after a time limit",
          "valueEl.value = ''" in function_body("clearRevealedSecret") and "REVEAL_SECONDS * 1000" in function_body("handleRevealSecret"))
    rotate_fields = re.findall(r'<input[^>]*id="secret-rotate-(?:new|confirm)"[^>]*>', HTML)
    check("C70: a rotated secret is typed twice into masked fields", len(rotate_fields) == 2 and all('type="password"' in f for f in rotate_fields)
          and "do not match" in function_body("handleRotateSecret"))
    check("F76: the new-API-key banner is cleared on dismiss, tab change, sign-out and a timer",
          "clearNewApiKeyBanner()" in function_body("switchTab") and "clearNewApiKeyBanner()" in function_body("resetClientState")
          and "setTimeout(clearNewApiKeyBanner" in function_body("showNewApiKey") and 'data-action="clearNewApiKeyBanner"' in function_body("showNewApiKey"))
    verify = function_body("verifyAuditChain")
    check("G23: verifying the audit chain is a POST", "'/api/auth/audit-logs/verify', { method: 'POST' }" in verify)
    check("G23: 'incomplete' and 'broken' are reported as such", "incomplete" in verify and "NOT FULLY PROTECTED" in verify and "AUDIT TRAIL PROBLEM" in verify)
    ledger = function_body("exportRunLedgerCsv")
    check("G24: the ledger export sends a date range", "params.set('from'" in ledger and "params.set('to'" in ledger
          and 'id="ledger-export-from"' in HTML and 'id="ledger-export-to"' in HTML)
    check("G24: the export file names say which dates they cover", "nexus_run_ledger_${" in ledger and "nexus_audit_log${range}" in function_body("exportAuditCsv"))


def test_polling():
    check("C67: the refresh runs only while the tab is visible and someone is signed in",
          "document.visibilityState !== 'visible' || !isSignedIn()" in function_body("pollTick"))
    check("C67: the refresh backs off when the server does not answer", "Math.pow(2, pollFailures)" in function_body("scheduleNextPoll"))
    check("C67: there is no fixed 4-second interval any more", "}, 4000);" not in JS)
    check("F73: an unchanged refresh leaves the table alone", "payloadText === lastJobsPayloadText" in function_body("loadJobs")
          and "payloadText === lastRunsPayloadText" in function_body("loadRuns"))
    check("F73: tables are redrawn through the focus-keeping helper",
          "replaceHtmlKeepingFocus(tbody" in function_body("renderJobsTable") and "replaceHtmlKeepingFocus(tbody" in function_body("renderRunsTable"))
    check("F79: a failed run-history load is shown, not swallowed", "Run history could not be loaded" in function_body("loadRuns"))
    check("F79: a notice says when the lists may be out of date", 'id="stale-data-notice"' in HTML and "setStaleNotice(" in JS)
    sockets = re.findall(r"new WebSocket\(([^)]*)", JS)
    check("C33: the live-output WebSocket goes to the page's own origin", len(sockets) == 1 and "window.location.host" in sockets[0], str(sockets))


def test_page_markup():
    dialogs = re.findall(r'<div id="([a-z-]+-modal)"', HTML)
    check("page: dialogs found", len(dialogs) >= 13, str(dialogs))
    for dlg in dialogs:
        start = HTML.index(f'<div id="{dlg}"')
        nxt = min([HTML.index(f'<div id="{d}"') for d in dialogs if HTML.index(f'<div id="{d}"') > start] + [len(HTML)])
        check(f"F81: dialog {dlg} has a close control marked data-close", "data-close" in HTML[start:nxt])
    check("F81: Escape presses the data-close control", "modal.querySelector('[data-close]')" in JS and "[onclick*=\"lose\"]" not in JS)
    bare = re.findall(r"<button(?![^>]*aria-label)[^>]*>\s*&times;\s*</button>", HTML)
    check("F81: no close button is a bare × without a name", not bare, str(len(bare)))
    a11y_test = (ROOT / "test_accessibility.py").read_text(encoding="utf-8")
    missing = [d for d in dialogs if f'("{d}"' not in a11y_test]
    check("F81: every dialog is covered by test_accessibility.py", not missing, ", ".join(missing))
    statement = (ROOT / "ACCESSIBILITY.md").read_text(encoding="utf-8")
    check("F81: ACCESSIBILITY.md states the current number of dialogs", f"{len(dialogs)} dialogs" in statement, f"{len(dialogs)} dialogs not mentioned")
    check("F81: ACCESSIBILITY.md no longer says styles and icons come from a CDN", "content delivery network" not in statement)
    logo = re.search(r'<button[^>]*id="nav-logo-home"[^>]*>', HTML)
    check("F81: the header logo is a named button", bool(logo) and "aria-label=" in logo.group(0))
    user = re.search(r'<input[^>]*id="login-username"[^>]*>', HTML)
    pw = re.search(r'<input[^>]*id="login-password"[^>]*>', HTML)
    check("F81: the sign-in fields say what they are for (autocomplete)",
          bool(user) and 'autocomplete="username"' in user.group(0) and bool(pw) and 'autocomplete="current-password"' in pw.group(0))
    out = re.search(r'<pre[^>]*id="log-stdout"[^>]*>', HTML)
    check("F81: live output is a log region", bool(out) and 'role="log"' in out.group(0))
    check("F82 (kept): the username placeholder names no default account",
          bool(user) and "admin" not in user.group(0).lower().replace("username", ""))


def test_vendored_icons():
    check("C131: the page loads no stylesheet or script from another host",
          not re.search(r'(?:href|src)="https?://', HTML), ", ".join(re.findall(r'(?:href|src)="(https?://[^"]+)', HTML)[:3]))
    css = STATIC / "vendor" / "fontawesome" / "css" / "all.min.css"
    check("C131: Font Awesome is served from this server", css.exists() and "/static/vendor/fontawesome/css/all.min.css" in HTML)
    if css.exists():
        digest = base64.b64encode(hashlib.sha512(css.read_bytes()).digest()).decode()
        # The same value the page pinned when it loaded this file from the CDN (Font Awesome Free 6.4.0).
        check("C131: the stylesheet is the published 6.4.0 file, byte for byte",
              digest == "iecdLmaskl7CVkqkXNQ/ZH/XLlvWZOJyj7Yy7tcenmpD1ypASozpmT/E0iPtmFIB46ZmdtAc9eNBvH0H/ZpiBw==", digest[:20])
        attrs = STATIC / "vendor" / ".gitattributes"
        check("C131: the vendored files are exempt from line-ending conversion (it would change the pinned hash)",
              attrs.exists() and "-text" in attrs.read_text(encoding="utf-8"))
        link = re.search(r'<link[^>]*vendor/fontawesome/css/all\.min\.css[^>]*>', HTML)
        check("C131: the page pins the vendored stylesheet by its hash", bool(link) and f'integrity="sha512-{digest}"' in link.group(0))
        wanted = set(re.findall(r"url\(\.\./webfonts/([^)]+)\)", css.read_text(encoding="utf-8")))
        have = {p.name for p in (STATIC / "vendor" / "fontawesome" / "webfonts").glob("*")}
        check("C131: every font file the stylesheet names is present", bool(wanted) and wanted <= have, ", ".join(sorted(wanted - have)))


# Loads app.js into a bare JavaScript context (no browser) and calls its functions with hostile input.
NODE_HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
const js = fs.readFileSync(process.argv[2], 'utf8');
const elements = {};
function el(id) {
    if (!elements[id]) {
        elements[id] = { id, innerHTML: '', textContent: '', value: '', className: '', disabled: false, attrs: {},
            classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
            contains() { return false; }, closest() { return null }, querySelectorAll() { return []; }, querySelector() { return null; },
            setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k] || null; }, removeAttribute(k) { delete this.attrs[k]; },
            focus() {}, appendChild() {}, scrollIntoView() {} };
    }
    return elements[id];
}
const store = () => { const m = {}; return { getItem: k => (k in m ? m[k] : null), setItem: (k, v) => { m[k] = String(v); }, removeItem: k => { delete m[k]; } }; };
const ctx = {
    console, JSON, Math, Date, Promise, URLSearchParams, Response, setTimeout() { return 0; }, clearTimeout() {}, setInterval() { return 0; }, clearInterval() {},
    document: { addEventListener() {}, getElementById: el, querySelectorAll() { return []; }, querySelector() { return null; }, activeElement: null, visibilityState: 'visible', body: el('body') },
    localStorage: store(), sessionStorage: store(), navigator: {}, alert() {}, confirm() { return true; }, prompt() { return null; },
    MutationObserver: function () { this.observe = () => {}; }, HTMLElement: function () {},
};
ctx.window = ctx; ctx.globalThis = ctx;
ctx.window.location = { protocol: 'https:', host: 'nexus.test', pathname: '/', search: '', reload() {} };
ctx.fetch = async () => { throw new TypeError('Failed to fetch'); };
vm.createContext(ctx);
vm.runInContext(js + `
;globalThis.__t = {
    formatErrorDetail, intArg, escapeHtml, jsArg, renderFieldChanges, changeIsTruncated, can, errorText, apiFetch,
    renderJobsTable, renderRunsTable,
    setUser(u) { currentUser = u; }, setJobs(v) { allJobs = v; }, setRuns(v) { allRuns = v; },
    token() { return authToken; }, storeAuthToken,
};`, ctx, { filename: 'app.js' });
const t = ctx.__t;
const out = {};
const XSS = '<img src=x onerror=alert(1)>';
out.detail_string = t.formatErrorDetail('plain');
out.detail_list = t.formatErrorDetail([{ loc: ['body', 'code'], msg: 'Field required' }, { msg: 'too short' }]);
out.detail_object = t.formatErrorDetail({ code: 'blackout_active', message: 'A window is active.' });
out.detail_empty = t.formatErrorDetail(undefined);
out.int_bad = t.intArg('7); alert(1); (');
out.int_nan = t.intArg(XSS);
out.int_ok = t.intArg(42);
out.guest_can = t.can('view');
t.setUser({ username: 'a', role: 'admin', permissions: ['view', 'operate', 'manage_jobs'] });
out.admin_can = [t.can('operate'), t.can('manage_users')];
t.setJobs([{ id: 1, name: 'n<b>', script_type: 'python', is_enabled: true, last_status: XSS, latest_run: { id: 5, status: XSS },
             schedule_type: 'interval', schedule_value: '5m"><script>x</script>', effective_server: XSS }]);
t.renderJobsTable([{ id: '1); alert(1); (', name: 'n<b>', script_type: 'python', is_enabled: true, last_status: XSS, latest_run: { id: 5, status: XSS },
             schedule_type: 'interval', schedule_value: '5m"><script>x</script>', effective_server: XSS, version: XSS }]);
out.jobs_html = elements['jobs-table-body'].innerHTML;
t.setRuns([{ id: 9, job_id: 1, status: XSS, trigger_type: XSS, duration_seconds: XSS, exit_code: XSS, queue_name: XSS }]);
t.renderRunsTable();
out.runs_html = elements['runs-table-body'].innerHTML;
out.diff_html = t.renderFieldChanges([
    { field: XSS, before: XSS, after: 2, before_display: XSS, after_display: 'Name <b>' },
    { field: 'script_content', before: 'a', after: 'b', line_diff: ['-' + XSS, '+b'], line_diff_truncated: true, line_diff_total: 5000 },
]);
t.setUser({ username: 'v', role: 'viewer', permissions: ['view'] });
t.renderJobsTable([{ id: 2, name: 'x', script_type: 'python', is_enabled: true, schedule_type: 'manual' }]);
out.viewer_html = elements['jobs-table-body'].innerHTML;
(async () => {
    const res = await t.apiFetch('/api/anything');
    out.network = { ok: res.ok, status: res.status, text: await t.errorText(res) };
    const html = new Response('<html><body>502 Bad Gateway</body></html>', { status: 502, headers: { 'Content-Type': 'text/html' } });
    out.html_error = await t.errorText(html);
    t.storeAuthToken('tok');
    out.token_storage = { session: ctx.sessionStorage.getItem('nexus_auth_token'), local: ctx.localStorage.getItem('nexus_auth_token') };
    console.log('RESULT ' + JSON.stringify(out));
})();
"""


def test_behaviour():
    node = shutil.which("node")
    if not node:
        skip("app.js parses and its functions behave", "Node.js is not installed")
        return
    proc = subprocess.run([node, "--check", str(STATIC / "app.js")], capture_output=True, text=True, timeout=120)
    check("app.js has no syntax error (node --check)", proc.returncode == 0, (proc.stderr or "")[:300])
    with tempfile.TemporaryDirectory(prefix="nexus_test_frontend_") as tmp:
        harness = Path(tmp) / "harness.js"
        harness.write_text(NODE_HARNESS, encoding="utf-8")
        proc = subprocess.run([node, str(harness), str(STATIC / "app.js")], capture_output=True, text=True, encoding="utf-8", timeout=120)
    line = next((ln for ln in (proc.stdout or "").splitlines() if ln.startswith("RESULT ")), None)
    check("app.js loads and runs outside a browser", bool(line), ((proc.stderr or "") + (proc.stdout or ""))[-600:])
    if not line:
        return
    out = json.loads(line[len("RESULT "):])
    check("errors: a string detail is shown as is", out["detail_string"] == "plain")
    check("errors: a validation list becomes readable text", out["detail_list"] == "code: Field required; too short", out["detail_list"])
    check("errors: an object detail shows its message", out["detail_object"] == "A window is active.", out["detail_object"])
    check("errors: a missing detail is empty text, not 'undefined'", out["detail_empty"] == "")
    check("errors: a network failure is a failed response with a readable message",
          out["network"]["ok"] is False and "Could not reach the server" in out["network"]["text"], str(out["network"]))
    check("errors: an HTML error page from a proxy is not shown as the message",
          "<html" not in out["html_error"] and "502" in out["html_error"], out["html_error"])
    check("ids: text that is not a number becomes 0", out["int_nan"] == "0" and out["int_bad"] == "7" and out["int_ok"] == "42",
          f"{out['int_nan']} {out['int_bad']} {out['int_ok']}")
    check("permissions: nobody signed in can do nothing", out["guest_can"] is False)
    check("permissions: a role can do what its list says and no more", out["admin_can"] == [True, False], str(out["admin_can"]))
    for name in ("jobs_html", "runs_html", "diff_html"):
        html = out[name]
        check(f"C126/C71: hostile values never become elements ({name})",
              "<img" not in html.lower() and "<script" not in html.lower() and "&lt;img" in html.lower(), html[:160])
    check("C71: an id that is not a number cannot break out of an inline handler",
          "alert(1)" not in re.sub(r"&lt;.*?&gt;", "", out["jobs_html"]), "")
    check("C125: a cut-off comparison carries the warning and the complete text",
          'role="alert"' in out["diff_html"] and "5000" in out["diff_html"] and "<details" in out["diff_html"] and " open" in out["diff_html"])
    check("C130: a name is shown with the stored value underneath", "Name &lt;b&gt;" in out["diff_html"] and "stored value: 2" in out["diff_html"])
    check("C68: a viewer's job row has no Run, Pause or Delete",
          not re.search(r"onRunButtonClick|toggleJob|deleteJob", out["viewer_html"]) and "openJobHistory" in out["viewer_html"])
    check("C32: the token goes to sessionStorage only", out["token_storage"] == {"session": "tok", "local": None}, str(out["token_storage"]))


def test_no_inline_script():
    """C32/C33: no inline handler anywhere, every data-action has a registered handler, CSP script-src is strict."""
    handler = re.compile(r"""[\s"'<]on[a-z]+\s*=\s*["']""")
    page_hits = [m.group(0) for m in re.finditer(r"<[a-zA-Z][^<>]*?\son[a-z]+\s*=", HTML)]
    check("C32: index.html has no on*= attribute", not page_hits, str(page_hits[:3]))
    js_hits = re.findall(r"""\bon(?:click|change|input|submit|keydown|keyup|load|error|focus|blur|mouse\w+)=["'\\]""", JS)
    check("C32: app.js builds no markup with an on*= attribute", not js_hits, str(js_hits[:3]))
    check("C32: no javascript: URL", "javascript:" not in HTML and "javascript:" not in JS)
    inline = re.findall(r"<script(?![^>]*\ssrc=)[^>]*>", HTML)
    check("C33: index.html has no inline <script>", not inline, str(inline))
    # Ids that reach data-args must be numbers: handlers look records up with ===, and "1" !== 1.
    str_ids = re.findall(r"const (?:jobId|custId|queueId|mwId|runId|latestRunId) = (?!Number\(|.*\? Number\()intArg\(", JS)
    check("C32: row ids in data-args are numbers, not strings", not str_ids, str(str_ids))
    registry = re.search(r"const UI_ACTIONS = \{(.*?)\n\};", JS, re.S)
    check("C32: the action registry exists", bool(registry))
    reg_names = set(re.findall(r"^\s+(\w+)[,(]", registry.group(1), re.M)) if registry else set()
    used = set(re.findall(r'data-action(?:-[a-z]+)?="(\w+)"', HTML + JS))
    check("C32: data-action is used", len(used) > 100, str(len(used)))
    check("C32: every data-action name has a registered handler", used <= reg_names, ", ".join(sorted(used - reg_names)))
    funcs = set(re.findall(r"^(?:async )?function (\w+)", JS, re.M))
    check("C32: every registered handler is a defined function", all(n in funcs or n in {"stopThenOpenAbout", "filterCustomerAndShowJobs", "playMasterVideo", "removeParentElement", "syncChangeApproveButton", "printPage"} for n in reg_names),
          ", ".join(sorted(n for n in reg_names if n not in funcs)))
    main_py = (ROOT / "app" / "main.py").read_text(encoding="utf-8")
    csp = re.search(r'"script-src ([^"]*)"', main_py)
    check("C32: the Content-Security-Policy script-src has no 'unsafe-inline'", bool(csp) and "unsafe-inline" not in csp.group(1), csp.group(1) if csp else "")
    sty = re.search(r'"style-src ([^"]*)"', main_py)
    check("C34: the Content-Security-Policy style-src has no 'unsafe-inline'", bool(sty) and "unsafe-inline" not in sty.group(1), sty.group(1) if sty else "")
    check("C34: index.html has no style= attribute and no <style> element", not re.search(r"<[a-zA-Z][^>]*\sstyle\s*=|<style[\s>]", HTML), "")
    check("C34: app.js has no style= in built markup, setAttribute('style') or cssText",
          not re.search(r"""\sstyle\s*=\s*["'\\]|<style[\s>]|setAttribute\(\s*["']style["']|cssText""", JS), "")


def main():
    test_escaping()
    test_session_and_identity()
    test_errors_and_confirmation()
    test_run_and_approval()
    test_secrets_and_audit()
    test_polling()
    test_page_markup()
    test_no_inline_script()
    test_vendored_icons()
    test_behaviour()
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED: " + "; ".join(FAILS))
        return 1
    print("All static front-end tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
