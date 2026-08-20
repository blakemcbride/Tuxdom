#!/usr/bin/env python3
"""Drive a real console login for a central user, from the host.

Works against either supported distribution.  This is the one login vector that
cannot be faked from inside the guest.  The
console path is agetty -> /bin/login, and login runs in local_login_t only when
init starts it -- exec'ing /bin/login from a root shell does not reproduce that
transition, so a test that did would prove nothing about the policy.  Attaching
to the serial console makes the guest's own getty do the work.
"""

import os
import pty
import re
import select
import subprocess
import sys
import time

DOM = os.environ.get("TUX_DOMAIN", sys.argv[1] if len(sys.argv) > 1 else "sd-selinux")
USER = os.environ.get("TUX_USER", "mary")
PASSWORD = os.environ.get("TUX_PASSWORD", "mary-test-password-1")


def main():
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp("sudo", ["sudo", "-n", "virsh", "console", DOM, "--force"])
        os._exit(127)

    out = ""
    # (pattern to wait for, what to send once it appears)
    script = [
        (r"Escape character|Connected to domain", "\n\n"),
        (r"login:\s*$", USER + "\n"),
        (r"[Pp]assword:", PASSWORD + "\n"),
        (r"\$|\]\$|~\]?\$", "id -un; cat /proc/self/attr/current | tr -d '\\0'; echo; echo CONSOLE_OK\n"),
        (r"CONSOLE_OK", "exit\n"),
    ]
    deadline = time.time() + 150
    idx = 0
    last_send = 0.0
    while time.time() < deadline and idx < len(script):
        r, _, _ = select.select([fd], [], [], 0.5)
        if fd in r:
            try:
                data = os.read(fd, 4096)
            except OSError:
                break
            if not data:
                break
            out += data.decode("utf-8", "replace")
        # strip ANSI so the prompt regexes see plain text
        clean = re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)", "", out)
        clean = clean.replace("\r", "")
        pat, send = script[idx]
        if re.search(pat, clean[-600:], re.M) and time.time() - last_send > 0.6:
            os.write(fd, send.encode())
            last_send = time.time()
            idx += 1
        elif idx == 0 and time.time() - last_send > 6:
            os.write(fd, b"\n")        # nudge a quiet getty
            last_send = time.time()

    # give the last command time to produce output
    end = time.time() + 8
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.5)
        if fd in r:
            try:
                data = os.read(fd, 4096)
            except OSError:
                break
            if not data:
                break
            out += data.decode("utf-8", "replace")

    os.write(fd, b"\x1d")              # Ctrl-] leaves virsh console
    time.sleep(1)
    try:
        os.kill(pid, 9)
        os.waitpid(pid, 0)
    except OSError:
        pass
    try:
        os.close(fd)
    except OSError:
        pass

    clean = re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)", "", out).replace("\r", "")
    print("---- console transcript (tail) ----")
    print("\n".join(l for l in clean.splitlines() if l.strip())[-1400:])
    print("---- end ----")

    if "CONSOLE_OK" not in clean:
        print("\n  FAIL  console login as %s did not reach a shell" % USER)
        return 1
    ctx = re.search(r"(\w+_u:\w+_r:\w+_t:\S+)", clean)
    print("\n  PASS  console login as %s succeeded%s"
          % (USER, (", session context " + ctx.group(1)) if ctx else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
