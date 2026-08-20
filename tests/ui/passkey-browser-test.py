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

#  WebAuthn refuses a bare IP address: the relying party id must be a real
#  domain name, so a browser pointed at https://192.168.122.70:8443 answers
#  "This is an invalid domain" before any code of ours runs.  That is not a
#  limitation of this test -- it is a deployment requirement of passkeys, and it
#  belongs in the operating notes: an installation reached by IP cannot offer
#  them at all.
#
#  So the browser is told to resolve a name to the server's address, and the
#  page is opened by that name.
import re as _re
_m = _re.match(r'https://([^:/]+)(:\d+)?', BASE)
SERVER_IP = _m.group(1) if _m else '127.0.0.1'
PORT_PART = _m.group(2) or '' if _m else ''
RP_HOST = 'sd-test.example'
#  Only the BROWSER gets the mapped name.  This script's own API calls keep
#  using the address, because nothing has told the host resolver about the name
#  outside of the browser process.
API_BASE = BASE
if _re.match(r'^\d+\.\d+\.\d+\.\d+$', SERVER_IP):
    BASE = 'https://' + RP_HOST + PORT_PART
    HOST_RULES = 'MAP ' + RP_HOST + ' ' + SERVER_IP
else:
    HOST_RULES = None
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
     "--user-data-dir=" + PROFILE]
    + (["--host-resolver-rules=" + HOST_RULES] if HOST_RULES else [])
    + ["about:blank"],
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
_req = urllib.request.Request(API_BASE + "/rest",
    data=json.dumps({"_class": "services/Mfa", "_method": "beginLogin",
                     "username": "admin", "password": ADMIN_PW}).encode(),
    headers={"Content-Type": "application/json"})
ADMIN_UUID = json.load(urllib.request.urlopen(_req, context=_ctx, timeout=30)).get("uuid", "")
_req = urllib.request.Request(API_BASE + "/rest",
    data=json.dumps({"_uuid": ADMIN_UUID, "_class": "services/Users",
                     "_method": "list", "search": USER}).encode(),
    headers={"Content-Type": "application/json"})
EMP_ID = next((u["userId"] for u in
               json.load(urllib.request.urlopen(_req, context=_ctx, timeout=30)).get("users", [])
               if u.get("username") == USER), None)


# ---------------------------------------------------------------- passkeys
#
# A real WebAuthn ceremony, driven by Chrome's virtual authenticator.
#
# There is no other honest way to test this.  A passkey is produced by hardware
# the server never sees, so a suite that fabricates the bytes would be testing
# its own idea of what an authenticator sends.  CDP's WebAuthn domain gives a
# software authenticator that behaves like the real thing -- it generates a key
# pair, signs the challenge, and increments its counter -- so what is exercised
# below is the browser API, the wire format, the CBOR decoding, the COSE key
# extraction, and the signature verification, end to end.

print()
print("=" * 70)
print("  Passkeys, with a virtual authenticator")
print("=" * 70)
print()

PASS = FAIL = 0
def ok(m):
    global PASS; PASS += 1; print("  PASS  %s" % m)
def bad(m, d=""):
    global FAIL; FAIL += 1; print("  FAIL  %s" % m)
    if d: print("        %s" % d)

def _admin(cls, method, extra):
    body = json.dumps({"_uuid": ADMIN_UUID, "_class": cls, "_method": method, **extra}).encode()
    r = urllib.request.Request(API_BASE + "/rest", data=body,
                               headers={"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, context=_ctx, timeout=30))

if EMP_ID:
    _admin("services/Users", "delete", {"userId": EMP_ID})
EMP_ID = _admin("services/Users", "create",
                {"username": USER, "displayName": "Zz Browser", "password": PW}).get("userId")
import atexit
atexit.register(lambda: EMP_ID and _admin("services/Users", "delete", {"userId": EMP_ID}))

ws.call("WebAuthn.enable")
auth = ws.call("WebAuthn.addVirtualAuthenticator", options={
    "protocol": "ctap2",
    "transport": "internal",
    "hasResidentKey": True,
    "hasUserVerification": True,
    "isUserVerified": True,
    "automaticPresenceSimulation": True,
})
AUTH_ID = auth.get("authenticatorId")
ok("a virtual authenticator is attached (%s)" % (AUTH_ID or "?")[:12])

ws.call("Page.navigate", url=BASE + "/")
time.sleep(9)
act("$$('username').setValue(%r)" % USER)
act("$$('password').setValue(%r)" % PW)
act("$$('login').element.click()")
time.sleep(9)
if not js("!!document.getElementById('portal-signin')"):
    bad("could not reach the portal to register a passkey")
else:
    ok("signed in with a password to begin with")

    act("$$('portal-nav-signin').element.click()")
    time.sleep(1)
    supported = js("!!(window.PublicKeyCredential && navigator.credentials)")
    ok("the browser offers passkeys") if supported else bad("no WebAuthn in this browser")

    act("$$('passkey-add').element.click()")
    time.sleep(9)
    listed = js("document.getElementById('passkeys-list').innerText")
    if isinstance(listed, str) and "Passkey" in listed and "no passkeys" not in listed:
        ok("a passkey was created and accepted by the server")
    else:
        bad("the passkey was not registered", str(listed)[:200])

    creds = ws.call("WebAuthn.getCredentials", authenticatorId=AUTH_ID).get("credentials", [])
    if creds:
        ok("and the authenticator is holding the credential (%d)" % len(creds))
    else:
        bad("the authenticator holds no credential")

    stored = _admin("services/Passkeys", "forUser", {"userId": EMP_ID}).get("passkeys", [])
    ok("the server stored it against the right person") if stored else bad("nothing stored server-side")

    # ---- sign in with it, from a clean page and no session -------------
    js("AppState.clear()")
    ws.call("Page.navigate", url=BASE + "/")
    time.sleep(8)
    result = js("""(async function(){
        try {
            const b = await Server.call('services/Passkeys','beginLogin');
            if (!b._Success) return 'begin failed';
            function u(s){const p=s.replace(/-/g,'+').replace(/_/g,'/');
                const bin=atob(p+'='.repeat((4-p.length%4)%4));
                const o=new Uint8Array(bin.length);
                for(let i=0;i<bin.length;i++)o[i]=bin.charCodeAt(i);return o;}
            function e(buf){const b2=new Uint8Array(buf);let s='';
                for(let i=0;i<b2.length;i++)s+=String.fromCharCode(b2[i]);
                return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
            const a = await navigator.credentials.get({publicKey:{
                challenge:u(b.challenge), rpId:b.rpId, userVerification:'preferred', timeout:60000}});
            const r = await Server.call('services/Passkeys','finishLogin',{
                challenge:b.challenge,
                credentialId:e(a.rawId),
                clientDataJSON:e(a.response.clientDataJSON),
                authenticatorData:e(a.response.authenticatorData),
                signature:e(a.response.signature)});
            return (r.ok ? 'signed-in:' : 'refused:') + (r.displayName || r.message || '');
        } catch (err) { return 'error:' + (err && err.message ? err.message : err); }
    })()""")
    if isinstance(result, str) and result.startswith("signed-in:"):
        ok("signing in with the passkey alone works (%s)" % result.split(":",1)[1])
    else:
        bad("could not sign in with the passkey", str(result)[:250])

    # ---- a challenge is single-use ------------------------------------
    replay = js("""(async function(){
        try {
            const b = await Server.call('services/Passkeys','beginLogin');
            function u(s){const p=s.replace(/-/g,'+').replace(/_/g,'/');
                const bin=atob(p+'='.repeat((4-p.length%4)%4));
                const o=new Uint8Array(bin.length);
                for(let i=0;i<bin.length;i++)o[i]=bin.charCodeAt(i);return o;}
            function e(buf){const b2=new Uint8Array(buf);let s='';
                for(let i=0;i<b2.length;i++)s+=String.fromCharCode(b2[i]);
                return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
            const a = await navigator.credentials.get({publicKey:{
                challenge:u(b.challenge), rpId:b.rpId, timeout:60000}});
            const payload = {challenge:b.challenge, credentialId:e(a.rawId),
                clientDataJSON:e(a.response.clientDataJSON),
                authenticatorData:e(a.response.authenticatorData),
                signature:e(a.response.signature)};
            const first  = await Server.call('services/Passkeys','finishLogin',payload);
            const second = await Server.call('services/Passkeys','finishLogin',payload);
            return (first.ok===true) + '/' + (second.ok===true);
        } catch (err) { return 'error:' + (err && err.message ? err.message : err); }
    })()""")
    if replay == "true/false":
        ok("the same signed challenge cannot be replayed a second time")
    else:
        bad("a replayed sign-in was accepted", str(replay)[:200])

    # ---- and now a password must stop working ---------------------------
    #
    # The whole point of "passkey required".  It can only be tested with
    # somebody who HAS a passkey -- setting it on anybody else is refused, which
    # is why tests/api/auth-policy-test.sh cannot reach this and this can.
    gid = _admin("services/Groups", "create",
                 {"name": "zzpasskeyreq", "description": "probe"}).get("groupId")
    try:
        _admin("services/Groups", "setMembership",
               {"groupId": gid, "userId": EMP_ID, "member": True})
        r = _admin("services/Mfa", "setGroupAuthPolicy",
                   {"groupId": gid, "policy": "PASSKEY_REQUIRED"})
        if r.get("_Success"):
            ok("'passkey required' can be set once the person has one")
        else:
            bad("could not require a passkey of somebody who has one", str(r)[:200])

        pw_try = json.load(urllib.request.urlopen(urllib.request.Request(
            API_BASE + "/rest",
            data=json.dumps({"_class": "services/Mfa", "_method": "beginLogin",
                             "username": USER, "password": PW}).encode(),
            headers={"Content-Type": "application/json"}), context=_ctx, timeout=30))
        if pw_try.get("uuid"):
            bad("a password still signed in while a passkey was required",
                "the policy is decoration if this passes")
        else:
            ok("and then the correct password no longer signs them in")

        # the passkey itself must still work, or the policy locks everybody out
        ws.call("Page.navigate", url=BASE + "/")
        time.sleep(8)
        still = js("""(async function(){
            try {
                const b = await Server.call('services/Passkeys','beginLogin');
                function u(s){const p=s.replace(/-/g,'+').replace(/_/g,'/');
                    const bin=atob(p+'='.repeat((4-p.length%4)%4));
                    const o=new Uint8Array(bin.length);
                    for(let i=0;i<bin.length;i++)o[i]=bin.charCodeAt(i);return o;}
                function e(buf){const b2=new Uint8Array(buf);let s='';
                    for(let i=0;i<b2.length;i++)s+=String.fromCharCode(b2[i]);
                    return btoa(s).replace(/[+]/g,'-').replace(/[/]/g,'_').replace(/=+$/,'');}
                const a = await navigator.credentials.get({publicKey:{
                    challenge:u(b.challenge), rpId:b.rpId, timeout:60000}});
                const r = await Server.call('services/Passkeys','finishLogin',{
                    challenge:b.challenge, credentialId:e(a.rawId),
                    clientDataJSON:e(a.response.clientDataJSON),
                    authenticatorData:e(a.response.authenticatorData),
                    signature:e(a.response.signature)});
                return r.ok === true ? 'yes' : ('no:' + (r.message || ''));
            } catch (err) { return 'error:' + (err && err.message ? err.message : err); }
        })()""")
        if still == "yes":
            ok("while the passkey still does -- the policy restricts, it does not lock out")
        else:
            bad("the passkey stopped working under its own policy", str(still)[:200])
    finally:
        if gid:
            _admin("services/Mfa", "setGroupAuthPolicy", {"groupId": gid, "policy": ""})
            _admin("services/Groups", "setMembership",
                   {"groupId": gid, "userId": EMP_ID, "member": False})
            _admin("services/Groups", "delete", {"groupId": gid})

print()
print("=" * 70)
print("  PASS: %d    FAIL: %d" % (PASS, FAIL))
print("=" * 70)
sys.exit(0 if FAIL == 0 else 1)
