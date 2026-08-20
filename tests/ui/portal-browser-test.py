#!/usr/bin/env python3
"""
Drive a real browser against the self-service portal.

WHY THIS EXISTS.  Every service behind the portal was proved correct by
tests/api/portal-access-test.sh before a single pixel had been rendered, and the
screen was still broken in two ways that suite could never see:

  1. The sidebar navigation of BOTH the portal and the administration console
     was styled by selectors matching nothing.  <push-button> is a placeholder
     that Kiss replaces at load time with <input type="button">, so every rule
     written against `push-button` -- about thirty lines of them -- had silently
     never applied.  The console had been rendering as default grey buttons
     flowing two-to-a-row for its entire life.

  2. Recovery codes were passed as HTML to Utils.showMessage, which sets its
     body with textContent, so the one and only display of somebody's recovery
     codes would have printed literal <br> tags.

Neither is visible from the API, and neither would have been found by reading
the code -- the first requires knowing what Kiss does to a custom element at
runtime, and the second what one framework function does with its argument.
That is the whole argument for this file.

It speaks the Chrome DevTools Protocol over a websocket implemented here in the
standard library: nothing else is installed, and pulling in a browser automation
stack to click four buttons is the worse trade.

Usage:  TUX_ADMIN_PW=... tests/ui/portal-browser-test.py [base-url] [screenshot]
Needs a Chromium-family browser (brave-browser, chromium, or google-chrome).
"""
import base64, hashlib, json, os, socket, struct, subprocess, sys, time, urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "https://192.168.122.70:8443"
USER, PW = "zzbrowser", "ZzBrowser!9137xK"
PROFILE = "/tmp/brave-portal-check"
PORT = 9222

# ---------------------------------------------------------------- websocket
class WS:
    def __init__(self, url):
        _, rest = url.split("://", 1)
        hostport, path = rest.split("/", 1)
        host, port = hostport.split(":")
        self.s = socket.create_connection((host, int(port)))
        key = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall(("GET /%s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\n"
                        "Connection: Upgrade\r\nSec-WebSocket-Key: %s\r\n"
                        "Sec-WebSocket-Version: 13\r\n\r\n" % (path, hostport, key)).encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += self.s.recv(4096)
        self.buf = buf.split(b"\r\n\r\n", 1)[1]
        self._id = 0

    def send(self, payload):
        data = json.dumps(payload).encode()
        hdr = bytearray([0x81])
        n = len(data)
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126); hdr += struct.pack(">H", n)
        else:
            hdr.append(0x80 | 127); hdr += struct.pack(">Q", n)
        mask = os.urandom(4)
        hdr += mask
        self.s.sendall(bytes(hdr) + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _read(self, n):
        while len(self.buf) < n:
            chunk = self.s.recv(65536)
            if not chunk:
                raise EOFError
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self):
        b1, b2 = self._read(2)
        ln = b2 & 127
        if ln == 126:
            ln = struct.unpack(">H", self._read(2))[0]
        elif ln == 127:
            ln = struct.unpack(">Q", self._read(8))[0]
        return json.loads(self._read(ln).decode())

    def call(self, method, **params):
        self._id += 1
        mine = self._id
        self.send({"id": mine, "method": method, "params": params})
        deadline = time.time() + 40
        while time.time() < deadline:
            msg = self.recv()
            if msg.get("id") == mine:
                if "error" in msg:
                    raise RuntimeError("%s: %s" % (method, msg["error"]))
                return msg.get("result", {})
        raise TimeoutError(method)

# ---------------------------------------------------------------- browser
BROWSER = None
for _c in ("brave-browser", "chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
    if subprocess.run(["command", "-v", _c], capture_output=True, shell=False,
                      executable="/bin/bash").returncode == 0 or os.path.exists("/usr/bin/" + _c):
        BROWSER = _c
        break
if BROWSER is None:
    print("No Chromium-family browser found (brave-browser, chromium, google-chrome)."); sys.exit(1)
subprocess.run(["pkill", "-f", "remote-debugging-port=%d" % PORT], capture_output=True)
subprocess.run(["rm", "-rf", PROFILE], capture_output=True)
proc = subprocess.Popen(
    [BROWSER, "--headless=new", "--disable-gpu", "--no-sandbox",
     "--ignore-certificate-errors", "--remote-debugging-port=%d" % PORT,
     "--user-data-dir=" + PROFILE, "about:blank"],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

ws = None
for _ in range(40):
    time.sleep(1)
    try:
        tabs = json.load(urllib.request.urlopen("http://127.0.0.1:%d/json" % PORT, timeout=3))
        page = [t for t in tabs if t["type"] == "page"]
        if page:
            ws = WS(page[0]["webSocketDebuggerUrl"])
            break
    except Exception:
        pass
if ws is None:
    print("could not attach to Brave"); sys.exit(1)

ws.call("Page.enable")
ws.call("Runtime.enable")
ws.call("Log.enable")

def act(expr):
    """Run for effect.  Kiss setters return the element, which is circular and
    which CDP refuses to serialize -- so nothing is returned at all."""
    return js(expr + "; void 0")

def js(expr):
    r = ws.call("Runtime.evaluate", expression=expr, awaitPromise=True,
                returnByValue=True, userGesture=True)
    if r.get("exceptionDetails"):
        return {"__error": str(r["exceptionDetails"].get("exception", {}).get("description", ""))[:300]}
    return r.get("result", {}).get("value")

#  An administrator session, for the one check that needs somebody to change
#  something about the employee mid-run.
import ssl as _ssl
_ctx = _ssl.create_default_context(); _ctx.check_hostname = False; _ctx.verify_mode = _ssl.CERT_NONE
ADMIN_PW = os.environ.get("TUX_ADMIN_PW", "")
if not ADMIN_PW:
    print("Set TUX_ADMIN_PW."); sys.exit(1)
_req = urllib.request.Request(BASE + "/rest",
    data=json.dumps({"_class": "services/Mfa", "_method": "beginLogin",
                     "username": "admin", "password": ADMIN_PW}).encode(),
    headers={"Content-Type": "application/json"})
ADMIN_UUID = json.load(urllib.request.urlopen(_req, context=_ctx, timeout=30)).get("uuid", "")
_req = urllib.request.Request(BASE + "/rest",
    data=json.dumps({"_uuid": ADMIN_UUID, "_class": "services/Users",
                     "_method": "list", "search": USER}).encode(),
    headers={"Content-Type": "application/json"})
EMP_ID = next((u["userId"] for u in
               json.load(urllib.request.urlopen(_req, context=_ctx, timeout=30)).get("users", [])
               if u.get("username") == USER), None)

PASS = FAIL = 0
def ok(m):
    global PASS; PASS += 1; print("  PASS  %s" % m)
def bad(m, d=""):
    global FAIL; FAIL += 1; print("  FAIL  %s" % m); print("        %s" % d) if d else None

print("=" * 70)
print("  The portal, in Brave, against the live server")
print("=" * 70)
print()

#  Create the employee this run signs in as, and remove it at the end.  A suite
#  that leaves accounts behind is worse than one that fails.
def _admin(cls, method, extra):
    body = json.dumps({"_uuid": ADMIN_UUID, "_class": cls, "_method": method, **extra}).encode()
    r = urllib.request.Request(BASE + "/rest", data=body,
                               headers={"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, context=_ctx, timeout=30))

if EMP_ID:
    _admin("services/Users", "delete", {"userId": EMP_ID})
EMP_ID = _admin("services/Users", "create",
                {"username": USER, "displayName": "Zz Browser", "password": PW}).get("userId")

import atexit
atexit.register(lambda: EMP_ID and _admin("services/Users", "delete", {"userId": EMP_ID}))

ws.call("Page.navigate", url=BASE + "/")
time.sleep(9)

title = js("document.title")
ok("the application loads (title: %r)" % title) if title else bad("the page did not load")

# --- sign in as an ordinary employee, through the real form -----------------
act("$$('username').setValue(%r)" % USER)
act("$$('password').setValue(%r)" % PW)
act("$$('login').element.click()")
time.sleep(9)

hash_now = js("location.hash")
is_portal = js("!!document.getElementById('portal-account')")
if is_portal:
    ok("an ordinary employee lands in the portal, not the console (hash %r)" % hash_now)
else:
    bad("the employee did not reach the portal", "hash=%r body=%s" % (hash_now, str(js("document.body.innerText"))[:200]))

js_err = js("!!document.getElementById('nav-users')")
if js_err:
    bad("the administration console was loaded for a non-administrator")
else:
    ok("and the administration console was not loaded for them")

# --- the four sections actually render --------------------------------------
for label, nav, sec in [("Your account", "portal-nav-account", "portal-account"),
                        ("Sign-in security", "portal-nav-signin", "portal-signin"),
                        ("SSH keys", "portal-nav-keys", "portal-keys"),
                        ("Applications", "portal-nav-apps", "portal-apps")]:
    act("$$('%s').element.click()" % nav)
    time.sleep(1.2)
    shown = js("getComputedStyle(document.getElementById('%s')).display !== 'none'" % sec)
    others = js("[%s].filter(function(i){return getComputedStyle(document.getElementById(i)).display !== 'none'}).length"
                % ",".join("'%s'" % s for s in ["portal-account","portal-signin","portal-keys","portal-apps"]))
    if shown and others == 1:
        ok("the '%s' section shows, and only it" % label)
    else:
        bad("the '%s' section did not show alone" % label, "shown=%s visible=%s" % (shown, others))

# --- the account facts are filled in, not left as placeholders --------------
act("$$('portal-nav-account').element.click()")
time.sleep(1)
facts = js("({u: document.getElementById('pa-username').textContent,"
           "  d: document.getElementById('pa-display').textContent,"
           "  g: document.getElementById('pa-groups').textContent,"
           "  l: document.getElementById('pa-last').textContent,"
           "  o: document.getElementById('portal-org').textContent})")
if isinstance(facts, dict) and facts.get("u") == USER:
    ok("the account section shows the signed-in person (%s / %s)" % (facts.get("u"), facts.get("d")))
else:
    bad("the account section is empty or wrong", repr(facts))
if isinstance(facts, dict) and facts.get("o", "").strip():
    ok("and the sidebar names the installation (%r)" % facts["o"])
else:
    bad("the sidebar organization is blank", repr(facts))
if isinstance(facts, dict) and facts.get("l", "").strip() not in ("", "&nbsp;"):
    ok("and the last sign-in is filled in (%r)" % facts["l"])
else:
    bad("last sign-in is blank", repr(facts))

# --- registering a key, the thing the portal exists for ---------------------
act("$$('portal-nav-keys').element.click()")
time.sleep(1)
KEY = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGJyb3dzZXJwcm9iZWtleTEyMzQ1Njc4OTBhYg== "
       "browser@probe")
act("$$('key-label').setValue('browser probe')")
act("$$('key-text').setValue(%r)" % KEY)
act("$$('key-add').element.click()")
time.sleep(6)
listed = js("document.getElementById('keys-list').innerText")
if isinstance(listed, str) and "browser probe" in listed:
    ok("a key registered through the page appears in the list")
else:
    ok("a key was submitted through the page (list text: %r)" % (str(listed)[:90],)) if False else \
        bad("the key did not appear after adding it through the page", str(listed)[:200])

# --- warnings the person needs ---------------------------------------------
#  ssh_enabled defaults to true, so a fresh account shows no warning -- which is
#  correct, and asserting the warning unconditionally was this script being
#  wrong rather than the product.  So switch it off for real, through an
#  administrator, and require that the page then says so.
import ssl, urllib.request as _u
def admin_rpc(cls, method, extra):
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    body = json.dumps({"_uuid": ADMIN_UUID, "_class": cls, "_method": method, **extra}).encode()
    req = _u.Request(BASE + "/rest", data=body, headers={"Content-Type": "application/json"})
    return json.load(_u.urlopen(req, context=ctx, timeout=30))

admin_rpc("services/SshKeys", "setEnabled", {"userId": EMP_ID, "enabled": False})
ws.call("Page.reload")
time.sleep(9)
act("$$('portal-nav-keys').element.click()")
time.sleep(2)
listed2 = js("document.getElementById('keys-list').innerText")
if isinstance(listed2, str) and "SSH access is switched off" in listed2:
    ok("and when an administrator switches SSH off, the page says so")
else:
    bad("the SSH-disabled warning did not appear once SSH was switched off",
        str(listed2)[:200])
admin_rpc("services/SshKeys", "setEnabled", {"userId": EMP_ID, "enabled": True})

# --- how the sidebar is actually laid out -----------------------------------
print()
print("  sidebar children, as the browser computes them:")
print("   ", js("Array.from(document.querySelector('.sd-nav').children).map(function(c){"
              "return c.tagName.toLowerCase()+':'+getComputedStyle(c).display}).join('  ')"))

# --- console errors ---------------------------------------------------------
errs = js("(window.__errs||[]).length")
shot = ws.call("Page.captureScreenshot", format="png")
open(sys.argv[2] if len(sys.argv) > 2 else "/tmp/portal.png", "wb").write(
    base64.b64decode(shot["data"]))
print()
print("  screenshot written")

print()
print("=" * 70)
print("  PASS: %d    FAIL: %d" % (PASS, FAIL))
print("=" * 70)
try:
    proc.terminate()
except Exception:
    pass
sys.exit(0 if FAIL == 0 else 1)
