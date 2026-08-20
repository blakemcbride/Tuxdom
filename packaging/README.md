# packaging

Four packages and one shared payload directory:

```
client-rpm/     builds tuxdom-client for Fedora/RHEL
client-deb/     builds tuxdom-client for Debian/Ubuntu
server-rpm/     builds tuxdom-server for Fedora/RHEL
server-deb/     builds tuxdom-server for Debian/Ubuntu
server-files/   the files BOTH server packages install
```

Nothing here is duplicated: the two `debian/` trees describe different packages,
and each spec installs a different set of files.

**`server-files/` is not a fifth package.** It is the payload — systemd units,
`server.xml`, the `server.ini` template, and the `tuxdom-kerberos` privileged helper
— referenced by `server-rpm/tuxdom-server.spec` and
`server-deb/debian/rules` alike, so a unit file is edited once and both
packages get it.

This directory was called `server/`, which sat in a list where everything else
was a package build and read as a third server package. The name says what it
holds now.

**There is no `client-files/`, and that asymmetry is deliberate.** The client's
payload lives beside the client's source, in `client/packaging/` — its systemd
unit, sudoers snippet, sshd config fragment, and tmpfiles entry. The server has
no equivalent home: its source is the Kiss web application under `admin/`, and
systemd units do not belong in a Java source tree.

See `docs/building.md` for prerequisites, commands, and what the builds
deliberately refuse to do.
