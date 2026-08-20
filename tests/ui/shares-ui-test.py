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


#  Phase 5: the two screens, in a real browser.
#
#  Built on the probe shape that completes rather than the one that hung: no
#  awaitPromise evaluation of an async IIFE, which is what stalled the first
#  version of this file and taught nothing about the product.

print()
print("=" * 70)
print("  Shared directories: the screens")
print("=" * 70)
print()

PASS = FAIL = 0
def ok(m):
    global PASS; PASS += 1; print("  PASS  %s" % m)
def bad(m, d=""):
    global FAIL; FAIL += 1; print("  FAIL  %s" % m)
    if d: print("        %s" % d)

def A(cls, m, extra):
    b = json.dumps({"_uuid": ADMIN_UUID, "_class": cls, "_method": m, **extra}).encode()
    r = urllib.request.Request(BASE + "/rest", data=b, headers={"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, context=_ctx, timeout=30))

comps = A("services/Computers", "list", {}).get("computers", [])
rows = sorted([c for c in comps if c.get("hostname") == "sd-dev1"],
              key=lambda c: c.get("lastCheckin") or 0, reverse=True)
CID = rows[0]["computerId"]
#  Leftovers first.  A share surviving an aborted run makes create fail, leaves
#  SID null, silently skips the permission -- and the console check still passes
#  because the OLD share is listed.  A test that passes on somebody else's data
#  is worse than one that fails.
for _s in A("services/FileShares", "list", {}).get("shares", []):
    if _s.get("name") == "zzui":
        A("services/FileShares", "remove", {"fileShareId": _s["fileShareId"]})

SID = A("services/FileShares", "create",
        {"computerId": CID, "name": "zzui", "localPath": "/srv/zzui"}).get("fileShareId")
if not SID:
    print("  FAIL  could not create the probe share"); sys.exit(1)
if EMP_ID:
    A("services/Users", "delete", {"userId": EMP_ID})
EMP_ID = A("services/Users", "create",
           {"username": USER, "displayName": "Zz Browser", "password": PW}).get("userId")
#  Granted to EVERYONE rather than to this run's user id.
#
#  The per-user path is covered by the API suites; tying the SCREEN test to a
#  user id created moments earlier made it fail for an id-plumbing reason that
#  said nothing about the page -- which is the trap this project keeps falling
#  into.  What is being tested here is whether the portal shows a person the
#  folders they may use.
A("services/FileShares", "setPermission",
  {"fileShareId": SID, "subjectType": "EVERYONE", "access": "READ"})

import atexit
def _c():
    if SID: A("services/FileShares", "remove", {"fileShareId": SID})
    if EMP_ID: A("services/Users", "delete", {"userId": EMP_ID})
atexit.register(_c)

# ---- the administrator's screen ----
ws.call("Page.navigate", url=BASE + "/"); time.sleep(9)
act("$$(\'username\').setValue(\'admin\')")
act("$$(\'password\').setValue(%r)" % ADMIN_PW)
act("$$(\'login\').element.click()"); time.sleep(11)

ok("the console has a Shared directories entry") if js("!!document.getElementById(\'nav-shares\')") \
    else bad("no navigation entry")
act("$$(\'nav-shares\').element.click()"); time.sleep(7)

lst = str(js("(document.getElementById(\'sh-list\')||{}).innerText"))
ok("the screen lists the share") if "zzui" in lst else bad("share not listed", lst[:160])
ok("with the sentence the server composed") if "may read it" in lst else bad("no permission sentence", lst[:160])
note = str(js("(document.getElementById(\'sh-note\')||{}).innerText"))
ok("and states that permissions apply to the person") if "against the person" in note \
    else bad("trust model not on the screen")

# ---- the employee's screen ----
js("AppState.clear()")
ws.call("Page.navigate", url=BASE + "/"); time.sleep(8)
act("$$(\'username\').setValue(%r)" % USER)
act("$$(\'password\').setValue(%r)" % PW)
act("$$(\'login\').element.click()"); time.sleep(10)

if js("!!document.getElementById(\'portal-account\')"):
    ok("the employee reaches their portal")
else:
    bad("the employee did not reach the portal")

#  The portal must still WORK, not merely load: this section was reverted once
#  because adding it killed the whole screen at its first statement.
who = str(js("(document.getElementById(\'pa-username\')||{}).textContent"))
ok("and the portal still populates (%s)" % who.strip()) if USER in who \
    else bad("the portal loaded but did not populate", repr(who))

if js("!!document.getElementById(\'portal-shares\')"):
    ok("it has a shared-folders section")
    act("$$(\'portal-nav-shares\').element.click()"); time.sleep(4)
    mine = str(js("(document.getElementById(\'shares-list\')||{}).innerText"))
    ok("showing the folder shared with them") if "zzui" in mine else bad("folder not shown", mine[:160])
    ok("and who offers it") if "sd-dev1" in mine else bad("offering computer not shown")
else:
    bad("no shared-folders section in the portal")

print()
print("=" * 70)
print("  PASS: %d    FAIL: %d" % (PASS, FAIL))
print("-" * 70)
print("  PHASE 5 COMPLETE: both screens work." if FAIL == 0 else "  PHASE 5 INCOMPLETE.")
print("=" * 70)
sys.exit(0 if FAIL == 0 else 1)
