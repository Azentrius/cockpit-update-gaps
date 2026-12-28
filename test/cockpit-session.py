#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The add-on in a real Cockpit session, on a throw-away machine with systemd
(CI, test workflow: job cockpit on the Ubuntu runner, job e2e-vm in Debian 13
and Ubuntu 26.04 VMs; never a machine you use). Playwright drives Chromium
through Cockpit's own login and shell:

  0. Cockpit before the add-on is installed: the errors the browser shows for
     Cockpit itself (on Ubuntu e.g. its */po.js), as the baseline;
  1. this build installed with apt;
  2. as an administrator: the page in Cockpit's menu; with no state yet it
     checks by itself, through update-gaps-scan.service (no network); the
     findings of test/cockpit-setup.sh on the page (the held package, the
     reboot flag); the state file 0644;
  3. "Refresh": a new check, a newer state;
  4. the regular check set up from the page (timer on), then switched off;
  5. a user without administrative access (German browser): the last state,
     the hint, no action;
  6. at the end, no JavaScript error and no failed request of the add-on's
     files or frame, and no error of another kind than the baseline's.

Environment: ADMIN_USER, ADMIN_PW (sudo group), PLAIN_USER, PLAIN_PW, NEW_DEB,
NEW_VERSION, HELD (test/cockpit-setup.sh); PLAYWRIGHT_WS, if set, the Playwright
server whose browser to use (in a VM the browser stays on the CI runner). Writes
screenshots, report.json and report.md to the folder given; exit 1 if a step failed.
"""
import json
import os
import re
import subprocess
import sys
import time

from playwright.sync_api import sync_playwright

URL = "https://localhost:9090"
E = os.environ
OUT = sys.argv[1] if len(sys.argv) > 1 else "cockpit-session"
FRAME = 'iframe[name$="/update-gaps"]'
STATE = "/var/lib/update-gaps/scan.json"
STATUS = "/var/lib/update-gaps/status.json"
ACCEPTED = "/var/lib/update-gaps/accepted.json"
os.makedirs(OUT, exist_ok=True)

report = {"environment": {}, "steps": [], "errors": [], "addon_files": []}
failed = False
errors = []          # [kind, text, url, user, phase]
PHASE = {"now": "baseline"}
OURS = "/update-gaps/"
responses = []
shots = 0
LAST = {"page": None}


def note(name, ok, detail=""):
    global failed
    failed |= not ok
    report["steps"].append({"step": name, "ok": bool(ok), "detail": detail})
    print(("OK   " if ok else "FAIL ") + name + (f" ({detail})" if detail else ""), flush=True)
    return ok


def root(*cmd, check=True):
    p = subprocess.run(["sudo", "env", "DEBIAN_FRONTEND=noninteractive", *cmd], capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(cmd)} -> {p.returncode}\n{p.stdout}\n{p.stderr}")
    return p.stdout.strip()


def shot(page, name):
    global shots
    shots += 1
    page.screenshot(path=os.path.join(OUT, f"{shots:02d}-{name}.png"), full_page=True)


def watch(page, who):
    page.on("console", lambda m: m.type == "error" and errors.append(
        ["console", m.text, (m.location or {}).get("url", ""), who, PHASE["now"]]))
    page.on("pageerror", lambda e: errors.append(["pageerror", f"{e.message}\n{e.stack or ''}", "", who, PHASE["now"]]))
    page.on("requestfailed", lambda r: errors.append(["requestfailed", r.failure or "", r.url, who, PHASE["now"]]))

    def response(r):
        if OURS in r.url:
            responses.append([r.url, r.status])
        if r.status >= 400:
            errors.append([f"http {r.status}", "", r.url, who, PHASE["now"]])
    page.on("response", response)


BASELINE = set()
EARLY_PING_RE = re.compile(r"received message before init:\s+ping")
BARE_ERROR_RE = re.compile(r"[A-Za-z_$][\w$]*")  # an error object without a text: its class ("ne" in Cockpit 360)


def kind(e):
    return (e[0], e[1] if e[0] != "console" else e[1].split(" because ")[0], e[2] if e[0] != "console" else "")


def ping_race(seen):
    """Cockpit's own, whatever is installed (the ids of the errors): cockpit-ws pings on a fixed beat,
    and a frame the ping reaches before its init message logs this in Cockpit's cockpit.js and closes
    its connection. If that is a page of Cockpit's, loaded hidden for its menu icon, it may then log
    the error it got as a bare object, such as the services page the failed cockpit.user() of its
    hooks.ts. That is a matter of timing, so the baseline seldom has it. In the add-on's own frame it
    would leave the page without data, and the steps above would fail."""
    race, closed = set(), set()
    for e in seen:
        text, script, session = e[1].strip(), e[2].split("?")[0], (e[3], e[4])
        if e[0] != "console":
            continue
        if EARLY_PING_RE.fullmatch(text) and script.endswith("/base1/cockpit.js"):
            closed.add(session)
            race.add(id(e))
        elif session in closed and BARE_ERROR_RE.fullmatch(text) and script.endswith(".js") and OURS not in script:
            race.add(id(e))
    return race


def poll(page, fn, seconds):
    end = time.monotonic() + seconds
    while True:
        v = fn()
        if v or time.monotonic() > end:
            return v
        page.wait_for_timeout(250)


def login(browser, user, pw, locale="en-US"):
    ctx = browser.new_context(ignore_https_errors=True, locale=locale, viewport={"width": 1440, "height": 1000})
    page = ctx.new_page()
    page.set_default_timeout(90000)
    watch(page, user)
    page.goto(URL + "/", wait_until="domcontentloaded")
    page.fill("#login-user-input", user)
    page.fill("#login-password-input", pw)
    page.click("#login-button")
    LAST["page"] = page
    page.wait_for_selector("iframe, #login-error-message:not(:empty)", state="attached")
    if not page.locator("iframe").count():
        raise RuntimeError(f"login of {user} refused: " + page.locator("#login-error-message").inner_text())
    return ctx, page


def admin_access(page, pw):
    btn = page.get_by_role("button", name=re.compile(r"^(Limited|Administrative) access$"))
    btn.first.wait_for()
    if "Limited" in btn.first.inner_text():
        btn.first.click()
        dlg = page.get_by_role("dialog")
        dlg.locator("input[type=password]").fill(pw)
        dlg.get_by_role("button", name=re.compile("Authenticate")).click()
    page.get_by_role("button", name="Administrative access").wait_for()
    return True


def open_page(page):
    link = page.locator('a[href$="/update-gaps"]').first
    link.wait_for()
    label = link.inner_text().strip()
    link.click()
    frame = page.frame_locator(FRAME)
    frame.locator("#ug-sig-version").wait_for()
    poll(page, lambda: "Update Gaps " in (frame.locator("#ug-sig-version").text_content() or ""), 60)
    return frame, label


MENU_TYPES = {"danger": "error", "warning": "warning", "info": "info"}   # Cockpit's page status types


def shown_status(page):
    """The status the page sent the shell for its menu entry (the shell keeps every page's in the
    session storage); "unset" before the first."""
    stored = json.loads(page.evaluate("() => sessionStorage.getItem('cockpit:page_status')") or "{}")
    return stored.get("localhost", {}).get("update-gaps", "unset")


def check_menu(page, lang, what):
    """The icon and its tooltip as the status verb says, as a user without sudo (the file is
    fresh, so nothing is out of date): its state (ok and none: no icon) and its summary."""
    verb = json.loads(root("cat", "/usr/share/cockpit/update-gaps/manifest.json"))["azentrius"]["status"]
    doc = json.loads(root("runuser", "-u", E["PLAIN_USER"], "--", *verb, "--lang", lang))
    want = {"type": MENU_TYPES[doc["state"]], "title": doc["summary"]} if doc["state"] in MENU_TYPES else None
    icon = page.locator('a[href$="/update-gaps"] .nav-item-status')
    poll(page, lambda: shown_status(page) == want and icon.count() == (1 if want else 0), 60)
    got = shown_status(page)
    return note(f"{what}: the status icon in the menu as `status --lang {lang}` says",
                got == want and icon.count() == (1 if want else 0),
                f"state {doc['state']}, sent {json.dumps(got, ensure_ascii=False)}, icons {icon.count()}")


def own_frame(page):
    """The add-on's frame, to run code in it."""
    return next(f for f in page.frames if f.name.endswith("/update-gaps"))


def state():
    try:
        return json.loads(root("cat", STATE))
    except (RuntimeError, ValueError):
        return None


def environment(browser):
    env = report["environment"]
    env["system"] = root("sh", "-c", ". /etc/os-release && echo \"$PRETTY_NAME\"") + ", kernel " + root("uname", "-r")
    env["cockpit"] = root("dpkg-query", "-W", "-f", "${Version}", "cockpit-ws")
    env["systemd"] = root("systemctl", "--version").splitlines()[0]
    env["python3"] = root("python3", "--version")
    env["browser"] = f"{browser.browser_type.name} {browser.version}"
    env["this build"] = E["NEW_VERSION"]


def run_dialog(page, frame, opener, seconds):
    opener.click()
    confirm = frame.locator("#ug-dialog-confirm")
    poll(page, lambda: confirm.is_visible() and confirm.is_enabled(), 60)
    title = (frame.locator("#ug-dialog-title").text_content() or "").strip()
    confirm.click()
    text = poll(page, lambda: (frame.locator("#ug-dialog-result").text_content() or "").strip(), seconds)
    ok = "is-ok" in (frame.locator("#ug-dialog-result").get_attribute("class") or "")
    log = frame.locator("#ug-dialog-log").text_content() or ""
    frame.locator("#ug-dialog-cancel").click()
    return title, text, ok, log


def main():
    with sync_playwright() as p:
        # In a VM the browser runs on the CI runner (python -m playwright run-server), the test here.
        ws = E.get("PLAYWRIGHT_WS")
        browser = p.chromium.connect(ws) if ws else p.chromium.launch()
        environment(browser)

        # 0. Cockpit on its own: the baseline of errors that are not the add-on's.
        ctx, page = login(browser, E["ADMIN_USER"], E["ADMIN_PW"])
        admin_access(page, E["ADMIN_PW"])
        page.goto(URL + "/system")
        page.wait_for_selector("iframe", state="attached")
        page.wait_for_timeout(3000)
        BASELINE.update(kind(e) for e in errors)
        note("Cockpit without the add-on: login, administrative access, the shell",
             not page.locator('a[href$="/update-gaps"]').count(), f"{len(BASELINE)} kinds of browser errors from Cockpit itself")
        ctx.close()

        # 1. This build.
        PHASE["now"] = "this build"
        root("apt-get", "install", "-y", "-q", E["NEW_DEB"])
        note("this build installed (apt)",
             root("dpkg-query", "-W", "-f", "${Version}", "cockpit-update-gaps").startswith(E["NEW_VERSION"]),
             root("dpkg-query", "-W", "-f", "${Version}", "cockpit-update-gaps"))
        note("the timer comes with the package, off",
             root("systemctl", "is-enabled", "update-gaps-scan.timer", check=False) == "disabled")

        # 2. As an administrator: the first check by itself.
        ctx, page = login(browser, E["ADMIN_USER"], E["ADMIN_PW"])
        note("administrator: administrative access", admin_access(page, E["ADMIN_PW"]))
        # Loaded hidden for the menu right after the login: it checks nothing by itself until shown.
        page.wait_for_selector(FRAME, state="attached")
        poll(page, lambda: shown_status(page) != "unset", 60)
        page.wait_for_timeout(3000)
        sig = (page.frame_locator(FRAME).locator("#ug-sig-version").text_content() or "").strip()
        note("after the login: the page loaded hidden for the menu, not started, no check yet",
             not page.locator(FRAME).is_visible() and sig == "Update Gaps" and state() is None and shown_status(page) is None,
             f"signature '{sig}', state {'none' if state() is None else 'written'}, sent {shown_status(page)!r}")
        frame, label = open_page(page)
        note("the page in the menu, this build's version",
             label == "Update Gaps" and E["NEW_VERSION"] in (frame.locator("#ug-sig-version").text_content() or ""),
             f"menu '{label}'")
        first = poll(page, lambda: state(), 300)
        poll(page, lambda: frame.locator("#ug-loading").is_hidden() and frame.locator("#ug-summary").is_visible(), 120)
        note("no state yet: the page checked by itself, through the service",
             bool(first) and first.get("root") is True and first.get("format") == 1,
             f"{len((first or {}).get('checks', []))} checks in {(first or {}).get('took_ms')} ms")
        mode = root("stat", "-c", "%a %U", STATE)
        note("the state file: root's, readable by everyone (0644)", mode == "644 root", mode)
        unit = root("systemctl", "show", "update-gaps-scan.service", "-p", "PrivateNetwork", "-p", "Result")
        note("the scan service ran without network and succeeded", "PrivateNetwork=yes" in unit and "Result=success" in unit,
             unit.replace("\n", ", "))
        checks = {c["check"]: c for c in (first or {}).get("checks", [])}
        broken = [f"{k}: {c.get('state')} {c.get('error') or c.get('reason') or ''}" for k, c in checks.items()
                  if c.get("state") in ("error", "timeout")]
        note("every check ran (no error, no time-out) in the real service", not broken, "; ".join(broken)[:400])
        hw = {k: checks.get(k) or {} for k in ("cpu", "firmware", "snaps")}
        note("CPU, firmware and snaps in the real service: the machine is a VM; fwupd and snapd as it has them",
             hw["cpu"].get("machine") == "vm" and hw["cpu"].get("state") in ("found", "none")
             and hw["firmware"].get("state") in ("found", "none", "skipped") and hw["snaps"].get("state") in ("found", "none"),
             "; ".join(f"{k} {c.get('state')} {c.get('machine') or c.get('reason') or ''} "
                       f"{[f.get('name') or f.get('kind') for f in c.get('findings') or []]}" for k, c in hw.items())[:400])
        held = frame.locator("#ug-card-held")
        note("the held package of the setup in its card", held.count() == 1 and E["HELD"] in (held.text_content() or ""),
             (held.text_content() or "no card")[:160] if held.count() else "no card")
        restart = frame.locator("#ug-card-restart")
        note("the reboot flag of the setup in its card", restart.count() == 1 and "linux-base" in (restart.text_content() or ""))
        shot(page, "first-check")

        # 2b. The status of the add-on (status contract): the command its manifest names, as a user
        # without sudo, from the file the service wrote.
        mode = root("stat", "-c", "%a %U", STATUS)
        manifest = json.loads(root("cat", "/usr/share/cockpit/update-gaps/manifest.json"))
        verb = manifest.get("azentrius", {}).get("status") or ["false"]
        out = root("runuser", "-u", E["PLAIN_USER"], "--", *verb, "--lang", "de", check=False)
        try:
            st = json.loads(out)
        except ValueError:
            st = {}
        items = {i.get("id"): i.get("state") for i in st.get("items", [])}
        note("the status for the Status Board: written by the service (0644), read without root, in German",
             mode == "644 root" and st.get("schema") == 1 and st.get("version") == E["NEW_VERSION"]
             and items.get("restart") == "warning" and st.get("state") in ("warning", "danger")
             and "Neustart" in json.dumps(st, ensure_ascii=False),
             f"{mode}; {st.get('state')}: {st.get('summary')}; {items}"[:400])
        check_menu(page, "en", "after the first check")

        # 3. Refresh: a new check.
        time.sleep(1.5)
        frame.locator("#ug-refresh").click()
        second = poll(page, lambda: (state() or {}).get("generated") != first.get("generated") and state(), 300)
        poll(page, lambda: frame.locator("#ug-refresh").is_enabled(), 120)
        note("Refresh: a new check, the button usable again", bool(second) and frame.locator("#ug-refresh").is_enabled(),
             f"{first.get('generated')} -> {(second or {}).get('generated')}")

        # 4. The regular check, set up from the page and switched off.
        title, text, ok, log = run_dialog(page, frame, frame.locator("#ug-timer-setup"), 300)
        timer = (root("systemctl", "is-enabled", "update-gaps-scan.timer", check=False),
                 root("systemctl", "is-active", "update-gaps-scan.timer", check=False))
        note("regular check set up from the page: timer on", ok and timer == ("enabled", "active"),
             f"{title} -> {text}; timer {timer}; log {log.strip()[:120]}")
        poll(page, lambda: frame.locator("#ug-timer-off").count() == 1, 60)
        shot(page, "timer-on")
        title, text, ok, log = run_dialog(page, frame, frame.locator("#ug-timer-off"), 120)
        timer = root("systemctl", "is-enabled", "update-gaps-scan.timer", check=False)
        note("regular check switched off from the page", ok and timer == "disabled", f"{title} -> {text}; timer {timer}")

        # 4b. Network data (stage 2), set up from the page: a real fetch from this runner, as the
        # unprivileged radar, then a scan that reads its data.
        before = (state() or {}).get("generated")
        title, text, ok, log = run_dialog(page, frame, frame.locator("#ug-radar-setup"), 600)
        radar_timer = root("systemctl", "is-enabled", "update-gaps-radar.timer", check=False)
        mode = root("stat", "-c", "%a %U", "/var/lib/private/update-gaps-radar/radar.json", check=False)
        unit = root("systemctl", "show", "update-gaps-radar.service", "-p", "DynamicUser", "-p", "Result", check=False)
        note("network data set up from the page: unprivileged radar, data 0644", ok and radar_timer == "enabled"
             and mode.startswith("644 ") and "DynamicUser=yes" in unit and "Result=success" in unit,
             f"{title} -> {text}; timer {radar_timer}; {mode}; {unit.replace(chr(10), ', ')}; log {log.strip()[-160:]}")
        after = poll(page, lambda: (state() or {}).get("generated") != before and state(), 120) or {}
        stage2 = {c["check"]: c for c in after.get("checks", []) if c["check"] in ("cve", "upstream", "newer")}
        # cve and newer read Canonical's and Launchpad's data: on Debian they do not apply, and say so.
        ubuntu = root("sh", "-c", '. /etc/os-release && echo "$ID"') == "ubuntu"
        here = {"cve", "upstream", "newer"} if ubuntu else {"upstream"}
        good = len(stage2) == 3 and all(
            c.get("state") in ("found", "none", "partial") if k in here
            else (c.get("state"), c.get("reason")) == ("skipped", "not-applicable") for k, c in stage2.items())
        note("the scan reads the network data: " + ("cve, upstream, newer checked" if ubuntu
                                                    else "upstream checked; cve and newer, for Ubuntu only, left out"),
             good, "; ".join(f"{k} {c.get('state')} {c.get('reason') or ''} {(c.get('radar') or {}).get('service')}"
                             for k, c in stage2.items()))
        poll(page, lambda: frame.locator("#ug-radar-off").count() == 1, 60)
        shot(page, "network-data")
        title, text, ok, log = run_dialog(page, frame, frame.locator("#ug-radar-off"), 120)
        radar_timer = root("systemctl", "is-enabled", "update-gaps-radar.timer", check=False)
        note("network data switched off from the page", ok and radar_timer == "disabled", f"{title} -> {text}; timer {radar_timer}")

        # 4c. Acknowledge the held package of the setup on the page (gaps-ctl.sh accept, gaps-accept.py
        # as root): accepted.json written, the finding marked, the status leaves it out; then take it back.
        before = (state() or {}).get("generated")
        title, text, ok, log = run_dialog(page, frame, frame.locator(f'#ug-card-held [data-accept][data-label="{E["HELD"]}"]'), 300)
        mode = root("stat", "-c", "%a %U", ACCEPTED, check=False)
        after = poll(page, lambda: (state() or {}).get("generated") != before and state(), 120) or {}
        held = next((c for c in after.get("checks", []) if c["check"] == "held"), {})
        marked = [f.get("package") for f in held.get("findings", []) if f.get("accepted")]
        try:
            st = json.loads(root("runuser", "-u", E["PLAIN_USER"], "--", *verb, "--lang", "en", check=False))
        except ValueError:
            st = {}
        item = next((i for i in st.get("items", []) if i.get("id") == "held"), {})
        note("a finding acknowledged from the page: accepted.json 0644, marked, left out of the status",
             ok and mode == "644 root" and marked == [E["HELD"]] and item.get("state") == "ok"
             and "acknowledged" in (item.get("detail") or ""),
             f"{title} -> {text}; {mode}; marked {marked}; held item {item.get('state')}: {item.get('detail')}; log {log.strip()[-160:]}")
        poll(page, lambda: frame.locator("#ug-card-held [data-unaccept]").count() == 1, 60)
        shot(page, "acknowledged")
        title, text, ok, log = run_dialog(page, frame, frame.locator("#ug-card-held [data-unaccept]"), 300)
        try:
            left = json.loads(root("cat", ACCEPTED)).get("accepted")
        except (RuntimeError, ValueError):
            left = None
        note("the acknowledgement taken back from the page", ok and left == [], f"{title} -> {text}; left {left}")
        ctx.close()

        # 5. Without administrative access (a user without sudo, German browser).
        ctx, page = login(browser, E["PLAIN_USER"], E["PLAIN_PW"], locale="de-DE")
        page.wait_for_selector(FRAME, state="attached")
        check_menu(page, "de", "without administrative access, German, before the page is opened")
        frame, label = open_page(page)
        poll(page, lambda: "Anzeige ohne administrativen Zugriff" in (frame.locator("#ug-status").text_content() or ""), 60)
        note("without administrative access: the last state, the hint, no action",
             "Anzeige ohne administrativen Zugriff" in (frame.locator("#ug-status").text_content() or "")
             and frame.locator("#ug-card-held").count() == 1 and frame.locator("#ug-timer-setup").count() == 0,
             (frame.locator("#ug-status").text_content() or "")[:160])
        shot(page, "no-admin")

        # 6. A link of the status (#/restart, as the Status Board jumps) opens the page at its card.
        page.goto(URL + "/update-gaps#/restart")
        frame = page.frame_locator(FRAME)
        frame.locator("#ug-card-restart").wait_for()
        at = poll(page, lambda: frame.locator("#ug-card-restart").evaluate(
            "e => e.getBoundingClientRect().top < 150 || scrollY + innerHeight >= document.documentElement.scrollHeight - 2"), 30)
        note("a link of the status (#/restart) opens the page at its card", bool(at))
        shot(page, "linked-card")

        # 7. The Status Board jumps with cockpit.jump; Cockpit keeps the loaded page and only changes
        # its location: to another card while it is shown, and into it while it is hidden.
        own = own_frame(page)
        own.evaluate("() => { window.ugNotReloaded = true; }")

        def at_card(card, how):
            # At the top, below the card's scroll margin, or as far as the page scrolls.
            top = "e => e.getBoundingClientRect().top"
            ok = poll(page, lambda: page.url.endswith("/update-gaps#/" + card) and frame.locator("#ug-card-" + card).evaluate(
                "e => (e.getBoundingClientRect().top > -2 && e.getBoundingClientRect().top < 150)"
                " || scrollY + innerHeight >= document.documentElement.scrollHeight - 2"), 30)
            kept = own.evaluate("() => window.ugNotReloaded === true")
            note(f"a link {how}: the card {card}, the page not loaded again", bool(ok) and kept,
                 f"{page.url.split('9090', 1)[-1]}, card at {round(frame.locator('#ug-card-' + card).evaluate(top))} px, "
                 f"{'not loaded again' if kept else 'loaded again'}")

        own.evaluate("p => cockpit.jump(p)", "/update-gaps#/held")
        at_card("held", "while the page is shown (cockpit.jump)")
        own.evaluate("p => cockpit.jump(p)", "/system")
        poll(page, lambda: not page.locator(FRAME).is_visible(), 30)
        system = next((f for f in page.frames if f.name.endswith("/system")), own)
        system.evaluate("p => cockpit.jump(p)", "/update-gaps#/restart")
        at_card("restart", "into the page while it is hidden")
        ctx.close()
        browser.close()


try:
    main()
except Exception as e:      # a step that could not even run counts as failed
    note("the session ran to its end", False, f"{type(e).__name__}: {e}"[:600])
    try:
        LAST["page"] and shot(LAST["page"], "failed")
    except Exception:
        pass

build = [x for x in errors if x[4] == "this build"]
ours = [x for x in build if OURS in x[1] + x[2]]
note("no JavaScript error and no failed request of the add-on's files or frame", not ours,
     "; ".join(f"{k} {u} {t[:120]}" for k, t, u, _, _ in ours)[:600])
race = ping_race(errors)
other = [x for x in build if x not in ours and kind(x) not in BASELINE and id(x) not in race]
note("no other error in Cockpit than those it shows without the add-on", not other,
     "; ".join(f"{k} {u} {t[:120]}" for k, t, u, _, _ in other)[:600]
     or f"{len(build)} errors with this build, all of kinds Cockpit shows on its own")
report["errors"] = errors
report["addon_files"] = sorted({u.split(OURS, 1)[1] + f" {s}" for u, s in responses})
with open(os.path.join(OUT, "report.json"), "w") as f:
    json.dump(report, f, indent=2, ensure_ascii=False)
md = ["## Update Gaps in a real Cockpit session", "", "| | |", "|---|---|"]
md += [f"| {k} | {v} |" for k, v in report["environment"].items()]
md += ["", "| Step | Result |", "|---|---|"]
md += [f"| {s['step']} | {'ok' if s['ok'] else 'FAILED'}{': ' + s['detail'] if s['detail'] else ''} |"
       for s in report["steps"]]
md += ["", "Errors Cockpit shows on its own, before the add-on is installed (the baseline): "
       + ("; ".join(sorted({f"{k} {u or t[:80]}" for k, t, u in BASELINE})) or "none")]
with open(os.path.join(OUT, "report.md"), "w") as f:
    f.write("\n".join(md) + "\n")
print("\n".join(md))
sys.exit(1 if failed else 0)
