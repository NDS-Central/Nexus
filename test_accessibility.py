"""
Accessibility regression test for the NexusOrchestrator web console (WCAG 2.2 A/AA via axe-core).

What it does
  1. Copies the app into a temp folder and starts it on a free local port with a throwaway database
     (your real scheduler.db, .env and project folders are never touched).
  2. Drives headless Edge/Chrome through the DevTools protocol.
  3. Runs axe-core (scripts/vendor/axe.min.js, v4.10.2, MPL-2.0) on every tab and on every dialog while open.
  4. Checks keyboard behaviour: dialogs take and return focus and close with Escape, every clickable element
     is keyboard reachable, tab stops all have names, selected tab / sort state / FAQ state are exposed.
  5. Stops everything it started and deletes the temp folder.

Requirements: pip install -r requirements-dev.txt (adds `websockets`) and Edge or Chrome installed.
Set BROWSER_PATH to point at a specific browser. Missing prerequisites SKIP the test (exit 0) unless
you pass --require, which makes them a failure (use that in CI).

Usage:  python test_accessibility.py [--require] [--verbose]
Exit code: 0 = pass (or skipped), 1 = accessibility failures, 2 = prerequisites missing with --require.

This is an automated check only. It does not replace screen-reader testing; see ACCESSIBILITY.md.
"""
import asyncio
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent
AXE_PATH = ROOT / "scripts" / "vendor" / "axe.min.js"
VERBOSE = "--verbose" in sys.argv
REQUIRE = "--require" in sys.argv

TABS = ["jobs", "runs", "customers", "orchestration", "security", "help"]
# Every dialog in index.html: (dialog id, JS that opens it, label for the report). A dialog can appear more than
# once when it has more than one kind of content (the change dialog shows requests, a job's versions and the
# deleted-job list). test_frontend_static.py fails when index.html has a dialog that is missing from this list.
_DEMO_CRED = "allCredentials=[{id:1,name:'a11y-demo',credential_type:'generic_secret'}];"
DIALOGS = [
    ("job-modal", "openCreateModal()", "new job"),
    ("customer-modal", "openCustomerModal()", "client folder"),
    ("credential-modal", "openCredentialModal()", "credential"),
    ("auth-modal", "openAuthModal()", "sign in"),
    ("about-modal", "openAboutModal()", "about"),
    ("assistant-modal", "openAssistant()", "help assistant"),
    ("license-modal", "openLicenseModal()", "license"),
    ("user-edit-modal", "openUserEditModal(1)", "edit user"),
    ("run-prompt-modal", "openRunPromptModal({id:1,name:'x'},[{name:'a',label:'A question'}])", "run parameters"),
    ("log-modal", "document.getElementById('btn-log-ask-assistant').classList.remove('hidden');document.getElementById('log-modal').classList.remove('hidden')", "run log"),
    ("job-changes-modal", "openChangeRequests()", "change requests"),
    ("job-changes-modal", "openJobHistory(allJobs[0].id)", "version history"),
    ("job-changes-modal", "openDeletedJobs()", "deleted jobs"),
    ("secret-reveal-modal", _DEMO_CRED + "openRevealSecretModal(1)", "show secret"),
    ("secret-rotate-modal", _DEMO_CRED + "openRotateSecretModal(1)", "rotate secret"),
]
AXE_TAGS = "['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa','best-practice']"
AXE_JS = (
    "axe.run(document,{runOnly:{type:'tag',values:" + AXE_TAGS + "}}).then(r=>JSON.stringify("
    "r.violations.flatMap(v=>v.nodes.map(n=>({id:v.id,impact:v.impact,target:n.target.join(' ').slice(0,110),"
    "msg:(n.any[0]&&n.any[0].message||n.failureSummary||'').slice(0,140)})))))"
)
# clickable elements that cannot be focused. None is allowed any more: the header logo is a keyboard control too.
ALLOWED_MOUSE_ONLY = []
CLICKABLE_JS = """
(() => {
  const bad = [];
  document.querySelectorAll('[data-action]').forEach(el => {
    if (el.offsetParent === null && getComputedStyle(el).position !== 'fixed') return;
    const native = ['A','BUTTON','INPUT','SELECT','TEXTAREA','SUMMARY'].includes(el.tagName);
    if (native || el.tabIndex >= 0) return;
    if (el.closest('button,a[href],select,[tabindex="0"]')) return;
    bad.push(el.getAttribute('data-action').slice(0,60));
  });
  return bad;
})()
"""
FOCUS_INFO_JS = """
(() => {
  const e = document.activeElement;
  if (!e || e === document.body) return null;
  const r = e.getBoundingClientRect(), cs = getComputedStyle(e);
  const hdr = document.querySelector('body > header');
  const hb = hdr ? hdr.getBoundingClientRect().bottom : 0;
  const lab = e.labels && e.labels.length ? e.labels[0].textContent : '';
  const name = (e.getAttribute('aria-label') || lab || e.textContent || e.value || e.title || e.placeholder || '').trim().slice(0,40);
  return {tag: e.tagName.toLowerCase(), id: e.id, name: name, visible: r.width > 0 && r.height > 0 && cs.visibility !== 'hidden',
          outline: cs.outlineStyle, hidden: r.top < hb - 1 && r.bottom > 0 && !hdr.contains(e)};
})()
"""


class Skip(Exception):
    pass


def find_browser():
    env = os.environ.get("BROWSER_PATH")
    if env and Path(env).exists():
        return env
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    ]
    for c in candidates:
        if Path(c).exists():
            return c
    for name in ("msedge", "google-chrome", "chromium", "chrome"):
        p = shutil.which(name)
        if p:
            return p
    return None


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_http(url, seconds=60):
    end = time.time() + seconds
    while time.time() < end:
        try:
            if httpx.get(url, timeout=2).status_code < 500:
                return True
        except Exception:
            time.sleep(0.5)
    return False


class Results:
    def __init__(self):
        self.failures = []
        self.checks = 0

    def check(self, ok, label, detail=""):
        self.checks += 1
        if ok:
            if VERBOSE:
                print(f"  ok    {label}")
        else:
            self.failures.append(f"{label}: {detail}" if detail else label)
            print(f"  FAIL  {label}  {detail}")


async def run_browser_checks(debug_port, base_url, res):
    import websockets

    tabs = httpx.get(f"http://127.0.0.1:{debug_port}/json").json()
    page = [t for t in tabs if t["type"] == "page"][0]
    axe_src = AXE_PATH.read_text(encoding="utf-8")
    async with websockets.connect(page["webSocketDebuggerUrl"], max_size=None) as ws:
        counter = 0
        browser_msgs = []  # console/log entries pushed by the browser, checked for CSP violations at the end

        async def cdp(method, params=None):
            nonlocal counter
            counter += 1
            my_id = counter
            await ws.send(json.dumps({"id": my_id, "method": method, "params": params or {}}))
            while True:
                msg = json.loads(await asyncio.wait_for(ws.recv(), 120))
                if msg.get("id") == my_id:
                    return msg
                if msg.get("method") == "Log.entryAdded":
                    browser_msgs.append(msg["params"]["entry"].get("text", ""))
                elif msg.get("method") == "Runtime.consoleAPICalled":
                    browser_msgs.append(" ".join(str(a.get("value", a.get("description", ""))) for a in msg["params"].get("args", [])))

        async def ev(js):
            r = await cdp("Runtime.evaluate", {"expression": js, "awaitPromise": True, "returnByValue": True})
            return r.get("result", {}).get("result", {}).get("value")

        async def press(key, code, vk, text=None):
            for kind in ("keyDown", "keyUp"):
                p = {"type": kind, "key": key, "code": code, "windowsVirtualKeyCode": vk}
                if text and kind == "keyDown":
                    p["text"] = text
                await cdp("Input.dispatchKeyEvent", p)

        async def axe_scan(label):
            await asyncio.sleep(1.2)
            raw = await ev(AXE_JS)
            found = json.loads(raw) if isinstance(raw, str) else None
            if found is None:
                res.check(False, f"axe [{label}]", "axe-core did not return results")
                return
            res.check(not found, f"axe [{label}]", f"{len(found)} violation(s)")
            for v in found[:15]:
                print(f"        {v['impact']:9} {v['id']:28} {v['target']}  {v['msg']}")

        await cdp("Page.enable")
        await cdp("Log.enable")
        await cdp("Runtime.enable")
        await cdp("Network.enable")
        await cdp("Network.setCacheDisabled", {"cacheDisabled": True})
        await cdp("Page.navigate", {"url": base_url + "/"})
        await asyncio.sleep(6)
        await ev(axe_src)
        res.check(await ev("typeof axe") == "object", "axe-core loaded in page")

        # ---- 1. axe on every tab, plus keyboard reachability / tab stops ----
        print("Scanning tabs...")
        for t in TABS:
            await ev(f"switchTab('{t}'); 1")
            await axe_scan("tab " + t)
            mouse_only = [c for c in (await ev(CLICKABLE_JS) or []) if c not in ALLOWED_MOUSE_ONLY]
            res.check(not mouse_only, f"keyboard reachable [{t}]", f"mouse-only clickables: {mouse_only[:3]}")
            res.check(await ev(f"document.getElementById('tab-{t}-btn').getAttribute('aria-selected')") == "true",
                      f"selected tab exposed [{t}]")
            await ev("document.getElementById('main-content').focus(); 1")
            seen = set()
            stops = bad = 0
            for _ in range(250):
                await press("Tab", "Tab", 9)
                info = await ev(FOCUS_INFO_JS)
                if not info:
                    break
                key = (info["tag"], info["id"], info["name"])
                if key in seen:
                    break
                seen.add(key)
                if info["tag"] == "video":
                    continue
                stops += 1
                problems = []
                if not info["visible"]:
                    problems.append("invisible")
                if info["hidden"]:
                    problems.append("under sticky header")
                if info["outline"] == "none":
                    problems.append("no focus outline")
                if not info["name"] and info["tag"] in ("button", "a", "select", "input"):
                    problems.append("no accessible name")
                if problems:
                    bad += 1
                    res.check(False, f"tab stop [{t}] {info['tag']}#{info['id']} '{info['name']}'", ", ".join(problems))
            res.check(stops >= 5, f"tab stops found [{t}]", f"only {stops}")

        # ---- 2. sort + FAQ state ----
        await ev("switchTab('jobs'); 1")
        await asyncio.sleep(1)
        await ev("document.querySelector('th.sortable-th').focus(); 1")
        await press("Enter", "Enter", 13, chr(13))
        await asyncio.sleep(0.5)
        res.check(await ev("document.querySelector('th.sortable-th').getAttribute('aria-sort')") in ("ascending", "descending"),
                  "sortable header exposes sort direction after keyboard activation")
        await ev("switchTab('help'); 1")
        await asyncio.sleep(1.5)
        first_faq = "document.querySelector('#faq-items-container button')"
        before = await ev(first_faq + ".getAttribute('aria-expanded')")
        await ev(first_faq + ".focus(); 1")
        await press("Enter", "Enter", 13, chr(13))
        await asyncio.sleep(0.5)
        after = await ev(first_faq + ".getAttribute('aria-expanded')")
        res.check(before in ("true", "false") and after in ("true", "false") and before != after,
                  "FAQ question toggles aria-expanded by keyboard", f"before={before} after={after}")
        res.check(await ev("document.activeElement.hasAttribute('aria-controls')") is True,
                  "FAQ keeps keyboard focus after toggling")

        # ---- 2b. a table that redraws itself must not take the keyboard position away ----
        await ev("switchTab('jobs'); 1")
        await asyncio.sleep(1.5)
        await ev("(()=>{const b=document.querySelector('#jobs-table-body tr[data-row-key] button[data-action=\"openJobHistory\"]'); if(b) b.focus(); return 1})()")
        before_key = await ev("(()=>{const r=document.activeElement&&document.activeElement.closest('[data-row-key]');return r?r.getAttribute('data-row-key'):null})()")
        await ev("lastJobsPayloadText=''; filterJobs(); 1")
        after = await ev("(()=>{const e=document.activeElement,r=e&&e.closest('[data-row-key]');return r?[r.getAttribute('data-row-key'),e.getAttribute('data-action')||'']:null})()")
        res.check(bool(before_key) and bool(after) and after[0] == before_key and "openJobHistory" in after[1],
                  "keyboard focus stays on the same row control when the jobs table is redrawn", f"before={before_key} after={after}")
        await ev("loadJobs(false, true).then(()=>1)")
        still = await ev("(()=>{const r=document.activeElement&&document.activeElement.closest('[data-row-key]');return r?r.getAttribute('data-row-key'):null})()")
        res.check(still == before_key, "keyboard focus survives the background refresh", f"before={before_key} after={still}")
        res.check(await ev("(()=>{const l=document.getElementById('log-stdout');return l.getAttribute('role')==='log'})()") is True,
                  "live output is exposed as a log region")
        res.check(await ev("(()=>{const l=document.getElementById('nav-logo-home');return !!l&&l.tagName==='BUTTON'&&!!l.getAttribute('aria-label')})()") is True,
                  "header logo is a named keyboard control")

        # ---- 3. dialogs ----
        print("Scanning dialogs...")
        await ev("switchTab('jobs'); 1")
        await asyncio.sleep(1)
        for dlg_id, opener, what in DIALOGS:
            dlg = dlg_id
            label = f"{dlg_id}: {what}"
            await ev(f"try{{ {opener} }}catch(e){{}} 1")
            await asyncio.sleep(1.3)
            state = await ev(
                "(()=>{const m=document.getElementById('" + dlg + "');return {open:!m.classList.contains('hidden'),"
                "role:m.getAttribute('role'),modal:m.getAttribute('aria-modal'),label:m.getAttribute('aria-labelledby'),"
                "focusIn:m.contains(document.activeElement),inert:document.querySelector('main').hasAttribute('inert')}})()") or {}
            res.check(state.get("open"), f"dialog opens [{label}]")
            res.check(state.get("role") == "dialog" and state.get("modal") == "true", f"dialog role [{label}]")
            res.check(bool(state.get("label")) and await ev(f"!!document.getElementById('{state.get('label')}')"),
                      f"dialog has accessible title [{label}]")
            res.check(state.get("focusIn"), f"focus moves into dialog [{label}]")
            res.check(state.get("inert"), f"page behind dialog disabled [{label}]")
            closer = await ev("(()=>{const c=document.getElementById('" + dlg + "').querySelector('[data-close]');"
                              "return c?(c.getAttribute('aria-label')||c.textContent||'').trim():null})()")
            res.check(bool(closer), f"dialog has a named close control [{label}]", f"found: {closer!r}")
            await axe_scan("dialog " + label)
            await press("Escape", "Escape", 27)
            await asyncio.sleep(0.6)
            res.check(await ev(f"document.getElementById('{dlg}').classList.contains('hidden')"), f"Escape closes dialog [{label}]")
            res.check(not await ev("document.querySelector('main').hasAttribute('inert')"), f"page re-enabled after [{label}]")
            await ev(f"document.getElementById('{dlg}').classList.add('hidden'); 1")

        # ---- CSP: the page is served by the real app with its real Content-Security-Policy header ----
        header = httpx.get(base_url + "/", timeout=10).headers.get("content-security-policy", "")
        style_src = next((d for d in header.split(";") if d.strip().startswith("style-src")), "")
        res.check(bool(style_src) and "unsafe-inline" not in style_src, "served CSP style-src has no 'unsafe-inline'", style_src)
        csp_hits = [m for m in browser_msgs if "Content Security Policy" in m or "Content-Security-Policy" in m]
        res.check(not csp_hits, "no CSP violations reported in the browser console", "; ".join(csp_hits[:3]))


def main():
    try:
        import websockets  # noqa: F401
    except ImportError:
        raise Skip("python package 'websockets' not installed (pip install -r requirements-dev.txt)")
    if not AXE_PATH.exists():
        raise Skip(f"axe-core not found at {AXE_PATH}")
    browser = find_browser()
    if not browser:
        raise Skip("no Edge/Chrome found (set BROWSER_PATH)")

    tmp = Path(tempfile.mkdtemp(prefix="nexus_a11y_"))
    procs = []
    res = Results()
    try:
        # throwaway copy of the app so the real project folders and database stay untouched
        site = tmp / "site"
        site.mkdir()
        shutil.copytree(ROOT / "app", site / "app", ignore=shutil.ignore_patterns("__pycache__", "docs_assets"))
        shutil.copy(ROOT / "run.py", site / "run.py")
        port, dbg = free_port(), free_port()
        env = dict(os.environ, PORT=str(port), HOST="127.0.0.1", AUTH_REQUIRED="false",
                   DATABASE_URL="sqlite:///" + (tmp / "a11y.db").as_posix(), PYTHONIOENCODING="utf-8",
                   # dummy key only so the Help Assistant launcher is shown and scanned; no API call is ever made
                   ANTHROPIC_API_KEY="a11y-test-key-not-used", ASSISTANT_ENABLED="true",
                   ASSISTANT_SEND_RUN_LOGS="true")
        for k in ("AUTH_SECRET_KEY", "AGENT_MODE_ENABLED", "CORS_ALLOWED_ORIGINS"):
            env.pop(k, None)
        log = open(tmp / "server.log", "w", encoding="utf-8")
        procs.append(subprocess.Popen([sys.executable, "run.py"], cwd=site, env=env, stdout=log, stderr=log))
        base = f"http://127.0.0.1:{port}"
        if not wait_http(base + "/health"):
            print((tmp / "server.log").read_text(encoding="utf-8", errors="replace")[-1500:])
            raise RuntimeError("test server did not start")

        # one job so table rows and row buttons are covered
        httpx.post(base + "/api/jobs", timeout=15, json={
            "name": "a11y-demo-job", "script_type": "powershell", "script_content": "Write-Host hi",
            "schedule_type": "interval", "schedule_value": "1h"})

        profile = tmp / "browser-profile"
        procs.append(subprocess.Popen(
            [browser, "--headless=new", f"--remote-debugging-port={dbg}", f"--user-data-dir={profile}",
             "--window-size=1366,900", "--no-first-run", "--disable-gpu", "about:blank"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        if not wait_http(f"http://127.0.0.1:{dbg}/json/version", 30):
            raise RuntimeError("browser did not start with remote debugging")

        asyncio.run(run_browser_checks(dbg, base, res))
    finally:
        for p in reversed(procs):
            try:
                p.terminate()
                p.wait(timeout=10)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        time.sleep(1)
        shutil.rmtree(tmp, ignore_errors=True)

    print()
    print(f"{res.checks} checks, {len(res.failures)} failed")
    if res.failures:
        print("ACCESSIBILITY TEST FAILED")
        return 1
    print("ACCESSIBILITY TEST PASSED (automated only; see ACCESSIBILITY.md for what still needs manual testing)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Skip as why:
        print(f"SKIPPED: {why}")
        sys.exit(2 if REQUIRE else 0)