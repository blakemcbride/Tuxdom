# Building the packages

The install instructions say `dnf install tuxdom-server`. That is what
an administrator does. It is not what *you* do first — there is no public
repository, so somebody has to build the file `dnf` installs. This document is
how.

Everything here has been run on the machine it describes; the commands are the
ones that produced the packages, not a reconstruction from the scripts.

There are four packages, and they build in two different places:

| Package | Built by | Where it must be built |
|---|---|---|
| `tuxdom-server` (RPM) | `packaging/server-rpm/build-server-rpm.sh` | Fedora / RHEL |
| `tuxdom-client` (RPM) | `packaging/client-rpm/build-client-rpm.sh` | Fedora / RHEL |
| `tuxdom-server` (deb) | `packaging/server-deb/build-server-deb.sh` | Debian / Ubuntu |
| `tuxdom-client` (deb) | `packaging/client-deb/build-client-deb.sh` | Debian / Ubuntu |

**The `.deb` builds must run on a Debian or Ubuntu machine.** They need
`dpkg-buildpackage` and the Debian toolchain; they cannot be cross-built from
Fedora. `tests/vm/README.md` describes standing one up.

There is a fifth directory, `packaging/server-files/`, which is not a package:
it holds the systemd units, `server.xml`, the `server.ini` template, and the
`tuxdom-kerberos` helper that *both* server packages install, so those are edited
once rather than twice. `packaging/README.md` covers the layout.

---

## Before you start

On Fedora, for the client package — it is C, and this is the whole list:

```
dnf install -y gcc make rpm-build \
    pam-devel openssl-devel libcurl-devel jansson-devel \
    libargon2-devel libselinux-devel selinux-policy-devel \
    systemd-rpm-macros
```

For the server package, add a JDK (21 or newer) and `rpm-build`:

```
dnf install -y java-21-openjdk-devel rpm-build systemd-rpm-macros
```

The server build downloads the Kiss framework's dependencies on first run, so
that machine needs network access. This is deliberate and is why the
application is built *before* `rpmbuild` rather than inside it: a clean
`rpmbuild` has no network, so a spec that downloaded dependencies in `%build`
would fail on any machine that had not already built once.

---

## Building the client package

```
packaging/client-rpm/build-client-rpm.sh
```

The result lands in `packaging/client-rpm/out/`:

```
tuxdom-client-0.1.0-1.fc44.x86_64.rpm
```

This package carries the agent, the NSS module, the PAM module, the SELinux
policy module, and the `tuxdom` command. It is architecture-specific
because it is compiled code.

## Building the server package

```
packaging/server-rpm/build-server-rpm.sh
```

The result lands in `packaging/server-rpm/out/`:

```
tuxdom-server-0.1.0-1.fc44.noarch.rpm
```

It is about 70 MB, because it carries Tomcat and the built web application.
This takes several minutes; most of it is the Kiss build, not `rpmbuild`.

Both scripts accept an output directory as their one argument.

---

## What the build refuses to do

Two behaviours worth knowing, because both look like bugs the first time:

**`application.ini` is never staged.** It holds the development database
password, and a source tarball is exactly the kind of thing that gets copied
somewhere less careful. The package ships a template and `setup` writes the
real one on the installed machine.

**The server build validates `server.xml` before packaging.** Tomcat does not
parse that file until it starts, which on a packaged server is after
installation on somebody else's machine — so a malformed file there produces a
server that installs cleanly and then refuses to start. XML also forbids `--`
inside a comment, which is easy to write by accident in ordinary prose and
produced exactly that failure once. The build fails loudly instead.

---

## Installing what you built

The packages are ordinary files. Copy them to the target machine and install
them by path:

```
dnf install ./tuxdom-server-0.1.0-1.fc44.noarch.rpm
```

`dnf` resolves the dependencies (Java, PostgreSQL, Kerberos, and the rest) from
the distribution's own repositories; only the package itself is local.

If you publish these to an internal repository, `dnf install
tuxdom-server` works as the Administrator's Guide describes, and that is
the point of doing so.

---

## Version numbers

The version is set in three places and they must agree: `VERSION=` in each build
script, `%global tux_version` in each spec, and `TUX_AGENT_VERSION` in
`client/agent/tux_agent.h`. The agent reports its version at every check-in and
the console shows it, so a disagreement here is not cosmetic — it makes the
fleet inventory wrong.
