#!/usr/bin/env python3
"""Exercise every login path against the tuxdom agent on a real machine.

Runs inside the test VM, on either supported distribution.  Each vector drives
the real program -- sshd, login, su, sudo, cron -- rather than calling PAM
directly, because each one reaches the agent by its own route and they fail
independently.

On Fedora it additionally runs with SELinux enforcing and attributes any AVC
denial to the vector that caused it; those checks are skipped on Debian, which
has no SELinux (its AppArmor policy confines nothing on the login path -- see
README).  Everything else runs identically on both, which is the point: the two
distributions wire PAM by completely different mechanisms and the observable
behaviour must not differ.
"""

import os
import pty
import shutil
import re
import select
import subprocess
import sys
import time

USER = os.environ.get("TUX_USER", "mary")
PASSWORD = os.environ.get("TUX_PASSWORD", "mary-test-password-1")
LOCAL_USER = os.environ.get("TUX_LOCAL_USER") or (
    "debian" if os.path.exists("/usr/sbin/pam-auth-update") else "fedora")
LOCAL_PASSWORD = os.environ.get("TUX_LOCAL_PASSWORD", "local-recovery-pw")
AUDIT = "/var/log/audit/audit.log"

# Debian calls the service "cron", Fedora "crond".
CRON_SERVICE = "cron" if os.path.exists("/usr/sbin/pam-auth-update") else "crond"


def _selinux_enforcing():
    """True only where there is a policy to have got wrong."""
    if not shutil.which("getenforce"):
        return False
    r = subprocess.run(["getenforce"], capture_output=True, text=True)
    return r.stdout.strip() == "Enforcing"


SELINUX = _selinux_enforcing()


def _dmesg():
    r = subprocess.run(["dmesg"], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else ""


#  Where the kernel ring buffer stood when this run began.  AppArmor denials are
#  judged against this the same way AVC denials are judged against the audit
#  log's offset -- otherwise a denial from an hour ago fails a run that was
#  clean, which is how a test earns a reputation for crying wolf.
DMESG_AT_START = len(_dmesg())

# Every domain that must be able to reach the agent's authentication socket.
# xdm_t is here because a graphical login is the one path that cannot be driven
# from a text-only test image -- so it is asserted against the policy instead of
# exercised, which is better than leaving it unchecked entirely.
PAM_DOMAINS = ["sshd_t", "local_login_t", "systemd_logind_t", "xdm_t",
               "crond_t", "unconfined_t"]

PASS = 0
FAIL = 0
results = []


def ok(name, detail=""):
    global PASS
    PASS += 1
    print("  PASS  %s%s" % (name, (" -- " + detail) if detail else ""))


def bad(name, detail=""):
    global FAIL
    FAIL += 1
    print("  FAIL  %s%s" % (name, (" -- " + detail) if detail else ""))


def audit_size():
    try:
        return os.path.getsize(AUDIT)
    except OSError:
        return 0


def avcs_since(offset):
    """Every AVC denial appended to the audit log since `offset`."""
    try:
        with open(AUDIT, "rb") as f:
            f.seek(offset)
            tail = f.read().decode("utf-8", "replace")
    except OSError:
        return []
    return [l for l in tail.splitlines() if "avc:  denied" in l]


def expect(argv, script, timeout=60, env=None):
    """Run argv on a pty.  `script` is a list of (regex, text-to-send).
    Returns (exitstatus, output)."""
    pid, fd = pty.fork()
    if pid == 0:
        if env:
            os.environ.update(env)
        try:
            os.execvp(argv[0], argv)
        finally:
            os._exit(127)

    out = ""
    pending = list(script)
    deadline = time.time() + timeout
    status = None
    while time.time() < deadline:
        r, _, _ = select.select([fd], [], [], 0.4)
        if fd in r:
            try:
                data = os.read(fd, 4096)
            except OSError:
                break
            if not data:
                break
            out += data.decode("utf-8", "replace")
            while pending:
                pat, send = pending[0]
                if re.search(pat, out[-800:], re.I | re.S):
                    os.write(fd, send.encode())
                    pending.pop(0)
                else:
                    break
        else:
            wpid, st = os.waitpid(pid, os.WNOHANG)
            if wpid:
                status = st
                break
    try:
        os.close(fd)
    except OSError:
        pass
    if status is None:
        try:
            os.kill(pid, 9)
        except OSError:
            pass
        try:
            _, status = os.waitpid(pid, 0)
        except OSError:
            status = -1
    return status, out


def vector(name, fn):
    """Run one login vector, then report both its outcome and, where there is a
    policy to get wrong, any AVC denial it caused."""
    off = audit_size()
    try:
        good, detail = fn()
    except Exception as e:                                  # noqa: BLE001
        good, detail = False, "harness error: %r" % (e,)
    time.sleep(1.5)                                          # let auditd flush
    if good:
        ok(name, detail)
    else:
        bad(name, detail)
    if SELINUX:
        denials = avcs_since(off)
        if denials:
            bad(name + ": AVC denials", "%d denial(s)" % len(denials))
            for d in denials[:6]:
                print("        " + d.strip()[:190])
        else:
            ok(name + ": no AVC denials")
        results.append((name, good, len(denials)))
    else:
        results.append((name, good, 0))


# ---------------------------------------------------------------- vectors

def v_nss():
    r = subprocess.run(["getent", "passwd", USER], capture_output=True, text=True)
    if r.returncode != 0 or USER not in r.stdout:
        return False, "getent passwd %s failed" % USER
    g = subprocess.run(["id", USER], capture_output=True, text=True)
    if "tuxdom-sudo" not in g.stdout:
        return False, "sudo group missing from id: " + g.stdout.strip()
    return True, g.stdout.strip()


def v_ssh():
    st, out = expect(
        ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
         "-o", "PreferredAuthentications=password,keyboard-interactive",
         "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1",
         "%s@localhost" % USER, "id -un; echo SSH_CONTEXT=$(cat /proc/self/attr/current | tr -d '\\0')"],
        [(r"password:", PASSWORD + "\n")], timeout=70)
    if "SSH_CONTEXT=" not in out:
        return False, "no shell; tail: " + out[-200:].replace("\n", " | ")
    ctx = re.search(r"SSH_CONTEXT=(\S+)", out)
    return True, "logged in, context " + (ctx.group(1) if ctx else "?")


def v_home():
    """First login must have created a home directory with the same labels
    useradd produces -- this is what the file transitions in the policy buy."""
    d = "/home/" + USER
    if not os.path.isdir(d):
        return False, "no home directory was created at " + d
    st = os.stat(d)
    if st.st_uid == 0:
        return False, "home directory is still owned by root"
    if not SELINUX:
        return True, "created, owned by uid %d, mode %o" % (st.st_uid, st.st_mode & 0o777)
    ctx = subprocess.run(["ls", "-Zd", d], capture_output=True, text=True).stdout.split()[0]
    if "user_home_dir_t" not in ctx:
        return False, "home directory mislabelled: " + ctx
    return True, "created and labelled " + ctx


def v_su():
    """su, run from an unprivileged account rather than from root.

    /etc/pam.d/su starts with "auth sufficient pam_rootok.so", so root's su
    skips the authentication stack completely -- any password works, including
    none.  Running it as root would report success for a user whose password was
    wrong and prove only that the name resolved."""
    st, out = expect(
        ["runuser", "-u", LOCAL_USER, "--", "su", "-", USER, "-c",
         "id -un; cat /proc/self/attr/current | tr -d '\\0'; echo SU_OK"],
        [(r"password:", PASSWORD + "\n")], timeout=60)
    if "SU_OK" not in out:
        return False, "su failed; tail: " + out[-220:].replace("\n", " | ")

    # And the same call with the wrong password must be refused, because a
    # check that only ever tries the right one cannot tell authentication from
    # mere name resolution.
    st, out = expect(
        ["runuser", "-u", LOCAL_USER, "--", "su", "-", USER, "-c", "echo SU_BAD"],
        [(r"password:", "definitely-not-the-password\n")], timeout=60)
    if "SU_BAD" in out:
        return False, "su accepted a WRONG password for %s" % USER
    return True, "su - %s succeeded, and a wrong password was refused" % USER


def v_sudo():
    """sudo run *as mary*, so it enters a sudo domain and consults the
    synthetic sudo group the agent serves."""
    st, out = expect(
        ["runuser", "-u", USER, "--", "sudo", "-k", "-S", "id", "-un"],
        [(r"password for|password:", PASSWORD + "\n")], timeout=60)
    if "root" not in out:
        return False, "sudo denied; tail: " + out[-220:].replace("\n", " | ")
    return True, "sudo as %s gave root" % USER


def v_cron():
    """cron runs the account and session PAM stacks in crond_t."""
    marker = "/tmp/sd-cron-ran"
    if os.path.exists(marker):
        os.unlink(marker)
    cron = "* * * * * /bin/sh -c 'id -un > %s 2>&1'\n" % marker
    p = subprocess.run(["crontab", "-u", USER, "-"], input=cron,
                       capture_output=True, text=True)
    if p.returncode != 0:
        return False, "could not install crontab: " + p.stderr.strip()
    subprocess.run(["systemctl", "restart", CRON_SERVICE], capture_output=True)
    deadline = time.time() + 100
    while time.time() < deadline:
        if os.path.exists(marker):
            who = open(marker).read().strip()
            subprocess.run(["crontab", "-u", USER, "-r"], capture_output=True)
            if who != USER:
                return False, "cron job ran as %r, expected %r" % (who, USER)
            return True, "cron job ran as %s" % USER
        time.sleep(3)
    subprocess.run(["crontab", "-u", USER, "-r"], capture_output=True)
    return False, "cron job never ran within 100s"


def v_logind():
    """A real logind session for the central user, and a user manager under it."""
    st, out = expect(
        ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
         "-o", "PreferredAuthentications=password,keyboard-interactive",
         "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1",
         "%s@localhost" % USER,
         "loginctl list-sessions --no-legend | head -3; "
         "systemd-run --user --scope --quiet /bin/echo USERMGR_OK 2>&1 || echo USERMGR_FAIL"],
        [(r"password:", PASSWORD + "\n")], timeout=70)
    if "USERMGR_OK" in out:
        return True, "systemd --user session started for %s" % USER
    return False, "systemd-run --user failed; tail: " + out[-220:].replace("\n", " | ")


def v_apparmor():
    """The AppArmor counterpart of v_grants.

    Ubuntu confines unix_chkpwd -- the helper pam_unix uses to check a password
    -- and that helper resolves the account first, which loads our NSS module.
    Denied, the module returns UNAVAIL and *every* authentication path fails at
    once, with logs that say "Authentication failure" and never mention this
    software.  Debian ships the same profile unenforced, so this only bites on
    Ubuntu; that is exactly why it is checked rather than assumed.
    """
    if not shutil.which("aa-status"):
        return True, "no AppArmor on this system"
    r = subprocess.run(["aa-status"], capture_output=True, text=True)
    if "unix-chkpwd" not in r.stdout:
        return True, "unix-chkpwd is not confined here; nothing to grant"
    if not os.path.exists("/etc/apparmor.d/local/unix-chkpwd"):
        return False, ("unix-chkpwd is confined but /etc/apparmor.d/local/unix-chkpwd "
                       "is missing -- every central login will fail")
    text = open("/etc/apparmor.d/local/unix-chkpwd").read()
    if "/run/tuxdom/nss.sock" not in text:
        return False, "the AppArmor override does not grant the identity socket"
    # And nothing may have been denied while the vectors above ran.  Only the
    # part of the ring buffer added since this run started counts.
    hits = [l for l in _dmesg()[DMESG_AT_START:].splitlines()
            if "DENIED" in l and "tuxdom" in l]
    if hits:
        return False, "%d AppArmor denial(s), e.g. %s" % (len(hits), hits[-1][-140:])
    return True, "unix-chkpwd is confined and granted the identity socket"


def v_grants():
    """Assert the policy actually carries every grant, not just the ones a
    text-mode image can exercise.  An optional_policy block whose type is
    missing is dropped silently -- the module still loads and the affected
    login path is denied at the worst possible moment -- so the grants are
    checked directly rather than inferred from the vectors that did run."""
    if not shutil.which("sesearch"):
        #  Not "True".  This is the only check that covers xdm_t on a text-mode
        #  image, and reporting PASS for an assertion that did not run is how a
        #  suite comes to certify a policy it never looked at.
        return False, "sesearch not installed, so no grant was asserted -- dnf install setools-console"
    missing = []
    for d in PAM_DOMAINS:
        if not type_exists(d):
            continue                      # legitimately absent on this install
        w = sesearch("-A", "-s", d, "-t", "tuxdom_var_run_t",
                     "-c", "sock_file", "-p", "write")
        c = sesearch("-A", "-s", d, "-t", "tuxdom_t",
                     "-c", "unix_stream_socket", "-p", "connectto")
        if not (w and c):
            missing.append(d)
    for d in attr_members("sudodomain"):
        if not sesearch("-A", "-s", d, "-t", "tuxdom_t",
                        "-c", "unix_stream_socket", "-p", "connectto"):
            missing.append(d)
    if missing:
        return False, "no agent access for: " + ", ".join(missing)
    if not sesearch("-T", "-s", "init_t", "-t", "tuxdom_exec_t", "-c", "process"):
        return False, "no init_t -> tuxdom_t domain transition"
    if not sesearch("-A", "-s", "init_t", "-t", "tuxdom_t", "-c", "process2"):
        return False, "NoNewPrivileges transition not permitted; agent will stay init_t"
    return True, "all login domains granted, transitions present"


def v_canary():
    """The agent is broken.  A local account must still log in and still have
    sudo -- and a central account must not get in.  SELinux adds a way for this
    to fail that the container tests cannot see, so it is re-checked here."""
    subprocess.run(["systemctl", "stop", "tuxdom-agent"], capture_output=True)
    try:
        st, out = expect(
            ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
             "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
             "-o", "NumberOfPasswordPrompts=1", "%s@localhost" % LOCAL_USER,
             "id -un; echo LOCAL_OK"],
            [(r"password:", LOCAL_PASSWORD + "\n")], timeout=60)
        if "LOCAL_OK" not in out:
            return False, "LOCKOUT: local account could not log in with the agent stopped"

        st, out = expect(
            ["runuser", "-u", LOCAL_USER, "--", "sudo", "-k", "-S", "id", "-un"],
            [(r"password for|password:", LOCAL_PASSWORD + "\n")], timeout=60)
        if "root" not in out:
            return False, "LOCKOUT: local account lost sudo with the agent stopped"

        st, out = expect(
            ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
             "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
             "-o", "NumberOfPasswordPrompts=1", "%s@localhost" % USER, "echo CENTRAL_GOT_IN"],
            [(r"password:", PASSWORD + "\n")], timeout=60)
        if "CENTRAL_GOT_IN" in out:
            return False, "central user authenticated with the agent stopped -- fail-open"
        return True, "local login and sudo survive; central login refused"
    finally:
        subprocess.run(["systemctl", "start", "tuxdom-agent"], capture_output=True)
        time.sleep(2)


def sesearch(*args):
    r = subprocess.run(["sesearch"] + list(args), capture_output=True, text=True)
    return [l for l in r.stdout.splitlines() if l.strip().startswith(("allow", "type_transition"))]


def type_exists(t):
    r = subprocess.run(["seinfo", "-t"], capture_output=True, text=True)
    return re.search(r"^\s*%s$" % re.escape(t), r.stdout, re.M) is not None


def attr_members(attr):
    r = subprocess.run(["seinfo", "-a" + attr, "-x"], capture_output=True, text=True)
    return [l.strip() for l in r.stdout.splitlines()
            if l.startswith(("\t", "   ")) and l.strip().endswith("_t")]


def distro():
    try:
        for line in open("/etc/os-release"):
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return "unknown"


def check_fixture():
    """Confirm the fixture AND this machine's prerequisites before running anything.

    These vectors need a central user who exists, may log in here, and has been
    granted sudo.  When that grant is missing every sudo-shaped check fails and
    reads exactly like a broken client -- which cost real debugging time once,
    because the container regression suite resets access rules and silently
    removed the grant between runs.  Failing here, with the reason, keeps a
    fixture problem from being mistaken for a defect.

    The machine checks below were added after this suite ran on a guest that had
    lost its scaffolding and reported four failures that all looked like product
    regressions: no password authentication in sshd (so ssh and logind could not
    work), no cron, and -- the alarming one -- a lockout canary reporting
    "LOCKOUT: local account could not log in", when in truth the local password
    supplied to the suite was simply not that account's password.  A canary that
    cries lockout for a bad credential is worse than no canary, because the one
    thing it exists to detect is the one thing nobody may ignore.
    """
    problems = []

    #  The local account's password is checked with the agent RUNNING, where it
    #  has nothing to do with this software.  If it fails here it is the
    #  credential, not a lockout.
    st, out = expect(["runuser", "-u", "nobody", "--", "su", "-", LOCAL_USER, "-c", "echo LOCAL_OK"],
                     [(r"password:", LOCAL_PASSWORD + "\n")], timeout=60)
    if "LOCAL_OK" not in out:
        problems.append("the local account %r does not accept TUX_LOCAL_PASSWORD, with the agent "
                        "running and this software not involved.  Fix the password before "
                        "trusting the lockout canary." % LOCAL_USER)

    if shutil.which("sshd"):
        r = subprocess.run(["sshd", "-T"], capture_output=True, text=True)
        if "passwordauthentication yes" not in r.stdout.lower():
            problems.append("sshd does not offer password authentication, so the ssh and logind "
                            "vectors cannot pass.  See tests/vm/README.md -- the override must "
                            "sort EARLIER than 50-cloud-init.conf.")
    if not shutil.which("crontab"):
        problems.append("cron is not installed, so the cron vector cannot run "
                        "(dnf install cronie / apt install cron).")
    if _selinux_enforcing() and not shutil.which("sesearch"):
        problems.append("sesearch is not installed, so the policy grants -- including xdm_t, "
                        "which nothing else here covers -- cannot be asserted "
                        "(dnf install setools-console).")
    r = subprocess.run(["getent", "passwd", USER], capture_output=True, text=True)
    if USER not in r.stdout:
        problems.append("%r does not resolve -- is the agent running and the "
                        "user enabled on the server?" % USER)
    else:
        g = subprocess.run(["id", USER], capture_output=True, text=True)
        if "tuxdom-sudo" not in g.stdout:
            problems.append(
                "%r is not in tuxdom-sudo -- the server has no SUDO grant "
                "for this user.  See tests/vm/README.md for the fixture." % USER)
    try:
        pwd_local = open("/etc/passwd").read()
    except OSError:
        pwd_local = ""
    if ("\n%s:" % LOCAL_USER) not in pwd_local and not pwd_local.startswith("%s:" % LOCAL_USER):
        problems.append("local account %r does not exist in /etc/passwd -- the "
                        "lockout canary needs a real local account" % LOCAL_USER)
    if problems:
        print("\nSETUP INCOMPLETE -- not running the vectors, because every")
        print("failure they produced would be misleading:\n")
        for p in problems:
            print("  * " + p)
        print()
        return False
    return True


def main():
    print("System:        %s" % distro())
    print("PAM mechanism: %s" % ("pam-auth-update" if os.path.exists("/usr/sbin/pam-auth-update")
                                 else "authselect"))
    print("SELinux:       %s" % ("enforcing" if SELINUX else "not enforcing (checks skipped)"))
    print("Local account: %s" % LOCAL_USER)

    if not check_fixture():
        return 2

    if SELINUX:
        agent_pid = subprocess.run(
            ["systemctl", "show", "-p", "MainPID", "--value", "tuxdom-agent"],
            capture_output=True, text=True).stdout.strip()
        try:
            ctx = open("/proc/%s/attr/current" % agent_pid).read().strip("\0\n")
        except OSError:
            ctx = "?"
        if "tuxdom_t" in ctx:
            ok("agent runs in its own confined domain", ctx)
        else:
            bad("agent is not confined", ctx)
    print()

    vector("NSS identity lookup", v_nss)
    vector("ssh login", v_ssh)
    vector("home directory creation", v_home)
    vector("su", v_su)
    vector("sudo", v_sudo)
    vector("cron job", v_cron)
    vector("logind + systemd --user", v_logind)
    if SELINUX:
        vector("SELinux policy grants (incl. xdm_t, unexercisable here)", v_grants)
    vector("AppArmor: the password helper may reach the agent", v_apparmor)
    vector("lockout canary with the agent stopped", v_canary)

    print()
    print("PASS=%d FAIL=%d" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
