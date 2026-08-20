#!/usr/bin/env python3
"""Attempt a real login on this machine and report what happened.

Runs on a managed computer during the Phase 7 demonstration.  It drives "su -",
which goes through the full PAM stack -- authenticate, account, session -- the
same three phases a console or ssh login performs, so a refusal here is the same
refusal a person would meet.

IT DOES NOT RUN su AS ROOT, and that is the whole point of the indirection
below.  /etc/pam.d/su begins with "auth sufficient pam_rootok.so", so when root
runs su the authentication stack is skipped entirely: any password succeeds, and
so does none at all.  A probe that ran su directly as root would report a
successful login for a user whose password was wrong, whose credential had been
deleted, or whose authentication was broken outright -- while proving only that
the name resolved.  So the attempt is made as an unprivileged local account,
where su has to actually authenticate.

Exit status: 0 login succeeded, 1 login refused, 2 the probe itself failed.

Usage:  login-probe.py <user> <password> [--sudo]

  --sudo   after logging in, check that the user actually has sudo, by using it.
"""

import os
import pty
import re
import select
import subprocess
import sys
import time


def attempt(argv, password, timeout=60):
    """Run argv on a pty, supplying the password when asked.  Returns output."""
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.execvp(argv[0], argv)
        finally:
            os._exit(127)

    out = ""
    sent = False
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
            if not sent and re.search(r"password[: ]", out[-400:], re.I):
                os.write(fd, (password + "\n").encode())
                sent = True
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
            os.waitpid(pid, 0)
        except OSError:
            pass
    return out


def unprivileged_user():
    """A local, non-root account with a real shell to run su from.

    Preference order: the recovery account the demonstration creates, then the
    cloud image's default user, then anything else local that could log in.
    """
    import pwd as _pwd
    for name in (os.environ.get("TUX_PROBE_VIA"), "opsadmin", "fedora", "debian"):
        if not name:
            continue
        try:
            e = _pwd.getpwnam(name)
        except KeyError:
            continue
        if e.pw_uid != 0 and "nologin" not in e.pw_shell and "false" not in e.pw_shell:
            return name
    for e in _pwd.getpwall():
        if 1000 <= e.pw_uid < 60000 and "nologin" not in e.pw_shell and "false" not in e.pw_shell:
            return e.pw_name
    return None


def main():
    args = [a for a in sys.argv[1:] if a != "--sudo"]
    want_sudo = "--sudo" in sys.argv[1:]
    if len(args) != 2:
        print("usage: login-probe.py <user> <password> [--sudo]", file=sys.stderr)
        return 2
    user, password = args

    via = unprivileged_user()
    if via is None:
        print("PROBE ERROR: no unprivileged local account to authenticate from; "
              "su as root would skip authentication entirely (pam_rootok)", file=sys.stderr)
        return 2

    marker = "TUX_LOGIN_OK"
    out = attempt(["runuser", "-u", via, "--", "su", "-", user, "-c",
                   "id -un; echo " + marker], password)

    if marker not in out:
        # Report the reason rather than just "no".  A demonstration that only
        # says "denied" cannot tell an authorization refusal from a broken
        # agent, and those need opposite responses.
        tail = " | ".join(l.strip() for l in out.splitlines() if l.strip())[-300:]
        print("REFUSED: " + tail)
        return 1

    if not want_sudo:
        print("OK")
        return 0

    # sudo -S reads the password from standard input, so this needs no pty and
    # no prompt matching.  Matching a prompt here is actively wrong: sudo's
    # first-use lecture contains the word "password", so a pty probe answers the
    # lecture instead of the prompt and then has nothing left to send when the
    # real prompt arrives.
    marker = "TUX_SUDO_OK"
    r = subprocess.run(["runuser", "-u", user, "--", "sudo", "-k", "-S", "sh", "-c",
                        "id -un; echo " + marker],
                       input=password + "\n", capture_output=True, text=True, timeout=60)
    combined = r.stdout + r.stderr
    if marker not in combined or "root" not in r.stdout:
        tail = " | ".join(l.strip() for l in combined.splitlines() if l.strip())[-300:]
        print("LOGIN OK, SUDO REFUSED: " + tail)
        return 1
    print("OK (with sudo)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
