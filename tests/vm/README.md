# VM tests

These tests need **real virtual machines**, which is why they are not part of
`tests/integration/`. Containers cannot answer the two questions asked here.

**SELinux.** Containers run unconfined: `getenforce` inside one reports the
host's mode, no domain transitions happen, and no AVC is ever raised. A policy
module can be completely broken and every container test still passes. That is
exactly how the five defects listed below survived a suite of 253 passing
checks.

**The other distribution.** Fedora and Debian wire PAM by entirely different
mechanisms — `authselect` generates `/etc/pam.d/system-auth`, `pam-auth-update`
assembles `/etc/pam.d/common-*` — and Debian leaves `/etc/nsswitch.conf` for us
to edit rather than generating it. The observable behaviour must not differ, and
the only way to know it does not is to run the same suite on both.

One suite covers all three. `guest-login-test.py` detects the platform and skips
what does not apply; the SELinux checks simply do not run where there is no
SELinux.

**Mandatory access control differs across all three, and it matters.** Fedora
enforces SELinux. Debian trixie loads AppArmor but confines nothing on the login
path — only `man`, `lsb_release`, `tcpdump` and `nvidia_modprobe` are in enforce
mode. Ubuntu 26.04 enforces **101** profiles, one of which is `unix-chkpwd`, and
that one breaks central login completely until the package's AppArmor override
is installed. "Debian and Ubuntu are the same" was the assumption that made this
worth testing.

## What is checked

| Vector | How it is driven | Fedora domain |
|---|---|---|
| NSS identity lookup | `getent` / `id` | any `nsswitch_domain` |
| ssh login | real `ssh` to localhost, password on a pty | `sshd_t` |
| console login | the guest's own serial getty, from the host | `local_login_t` |
| home directory creation | ownership, and label where there is one | `tuxdom_t` |
| su | `su -` on a pty | user domain |
| sudo | `sudo` run as the central user | `sudodomain` |
| cron | a real crontab entry that must execute | `crond_t` |
| logind + `systemd --user` | user manager inside an ssh session | `systemd_logind_t` |
| graphical login | the real gdm greeter, keys sent through libvirt | `xdm_t` |
| SELinux policy grants | `sesearch` against the loaded policy | all |
| AppArmor override | the profile, plus denials raised during the run | — (Ubuntu) |
| lockout canary | agent stopped: local login and sudo must survive | — |

`xdm_t` is the one domain a text-mode image cannot exercise, so `v_grants`
asserts the rule against the loaded policy with `sesearch` and applies the same
assertion to every other domain as a cross-check on the vectors that *did* run.
That check is verified to fail when the module is unloaded — a test that cannot
fail proves nothing. It is still an assertion about policy rather than a login,
which is what `gdm-login-test.sh` now adds on a VM with graphics.

Under SELinux every vector also records the audit log offset before it runs and
reports any AVC denial that appeared during it, so a denial is attributed to the
login path that caused it instead of surfacing as an anonymous pile at the end.

## Server-side fixture

The suite needs a central user who resolves, may log in, and **has been granted
sudo**. It checks this up front and refuses to run the vectors without it,
because a missing grant makes every sudo-shaped check fail in a way that reads
exactly like a broken client. Note that `tests/integration/phase3-test.sh`
resets access rules, so running the container suite in between removes the
grant.

```sh
# against the running server, as the console admin
mary=$(srv user mary 'mary-test-password-1')
srv rpc services/Access create \
  ",\"permission\":\"SUDO\",\"subjects\":[{\"type\":\"USER\",\"id\":$mary}],\"targets\":[{\"type\":\"ALL_COMPUTERS\"}]"
```

## Provisioning

Fedora 44 (SELinux enforcing) and Debian 13 (trixie):

```sh
# Fedora
curl -LO https://download.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2

# Debian
curl -LO https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2

sudo cp <image> /var/lib/libvirt/images/<name>.qcow2
sudo qemu-img resize /var/lib/libvirt/images/<name>.qcow2 12G
sudo virt-install --name <name> --memory 2048 --vcpus 2 \
    --disk path=/var/lib/libvirt/images/<name>.qcow2,format=qcow2 \
    --os-variant fedora40|debian12 --network network=default \
    --cloud-init root-password-file=./pw,root-ssh-key=./key.pub,network-config=./net.yaml,disable=on \
    --import --graphics none --noautoconsole
```

Gotchas that cost time once each, recorded so they do not cost it again:

- **The Fedora cloud image never gets a DHCP lease.** Give both VMs a static
  address through cloud-init `network-config` (v2 `ethernets:` with `addresses:`
  and a default route via `192.168.122.1`). `root-ssh-key` works on both images,
  so no offline key injection is needed. If you ever do write files into an
  image offline, `touch /.autorelabel` as well — otherwise
  `/root/.ssh/authorized_keys` is mislabelled and sshd refuses it.
- **sshd takes the *first* value it sees.** Both images ship
  `PasswordAuthentication no` in `50-cloud-init.conf`, so a test override must
  sort *earlier*: `01-test.conf`, not `99-test.conf`.
- **The guests have no route to the host's dnsmasq.** DNS to `192.168.122.1:53`
  is dropped by the host firewall, which hangs `apt`/`dnf` on name resolution
  while raw outbound IP traffic works fine. Point the guest at a public resolver
  rather than opening port 53 on the host.
- **Fedora needs `cronie` and `setools-console`; Debian needs `cron`.** Neither
  image ships them.
- **The graphical guest is the one exception to `--graphics none`.** Build it with
  `--graphics vnc` and `dnf install -y gdm gnome-shell gnome-session`, then
  `systemctl set-default graphical.target`. Without a graphics device there is
  no framebuffer, so `virsh send-key` has nothing to type into and
  `virsh screenshot` has nothing to capture — and the whole point of that guest
  is that the login is driven from outside.

**The machines currently defined**, and what each is for:

| Domain | Address | Role |
|---|---|---|
| `sd-server` | .70 | Fedora server (rebuilt by `tests/acceptance/provision.sh`) |
| `sd-acct1` | .71 | Fedora client, Accounting |
| `sd-acct2` | .72 | Debian client, Accounting |
| `sd-dev1` | .73 | Fedora client, Developers |
| `sd-ubuntu` | .74 | Ubuntu 26.04 client — the AppArmor platform |
| `sd-gdm` | .75 | Fedora with gdm and `--graphics vnc`, for the graphical login |
| `sd-deb2` | .78 | Debian 13 client, and the machine the `.deb` is built on |
| `sd-debian` | .60 | Debian **server**, from the E.1 packaging work |

`sd-debian` predates the demo key and does not accept it; its root password is
not the one in `$WORK/rootpw` either. `sd-deb2` exists because of that — it was
built from the same base image with the demo key, and it is where
`packaging/client-deb/build-client-deb.sh` should run, since a `.deb` built on Ubuntu links
against a newer glibc than Debian 13 provides.

If a guest cannot reach the server on the host, the host firewall is the usual
cause. Open only the bridge, and close it afterwards:

```sh
sudo ufw allow in on virbr0 to any port 8001 proto tcp
sudo ufw route allow in on virbr0        # only if the guest needs outbound too
```

## Running

Install the client (RPM on Fedora, `.deb` on Debian), join, then:

```sh
# in the guest, as root
python3 guest-login-test.py

# on the host -- console login cannot be driven from inside the guest
python3 console-login-test.py <libvirt-domain-name>
```

The console test drives `virsh console` under a pty. Exec'ing `/bin/login` from
a root shell does **not** reproduce the console path: `local_login_t` is entered
only when init starts `login`, so a test that shortcut it would prove nothing.

Credentials come from the environment: `TUX_USER`, `TUX_PASSWORD`,
`TUX_LOCAL_USER`, `TUX_LOCAL_PASSWORD`. The defaults match the fixture above.

**Machines provisioned by `tests/acceptance/` use different credentials**, because
the demonstration reads better with them — `mary-demo-password-1` and a local
recovery account `opsadmin` / `recovery-pw-1`. Running these suites against
those machines without setting the environment produces failures that look
exactly like product defects: the console vector reports "Login incorrect", and
the lockout canary reports LOCKOUT. `check_fixture` now refuses to run the
vectors when the local password is wrong, but the central one is worth
remembering:

```sh
TUX_USER=mary TUX_PASSWORD=mary-demo-password-1 \
TUX_LOCAL_USER=opsadmin TUX_LOCAL_PASSWORD=recovery-pw-1 python3 guest-login-test.py
```

Three suites run from the host against whole machines rather than one guest:

```sh
tests/vm/database-unavailable-test.sh  [server-ip] [client-ip]  # 16 checks
tests/vm/upgrade-test.sh               [server-ip] [client-ip]  # 28 checks
tests/vm/server-faults-test.sh         [server-ip]              # 27 checks
tests/vm/join-rollback-test.sh         [client-ip] [server-url] # 14 checks
tests/vm/operational-hazards-test.sh   [server-ip] [client-ip]  # 17 checks
tests/vm/gdm-login-test.sh             [domain] [ip]            # 13 checks
```

`upgrade-test.sh` ends by putting the interruption *inside* a schema migration:
another session takes an `ACCESS EXCLUSIVE` lock on the table migration 5 alters,
so the migration stops in `apply()` at a known point instead of the test racing
a timer. Those lock-holding sessions are terminated in the database, not just
killed as client processes — a backend keeps its lock until the connection
actually goes away, and a leftover holder from an earlier run blocks the next
one in a way that looks exactly like the migration failing to apply.

`server-faults-test.sh` and `join-rollback-test.sh` need a console administrator
to mint enrollment codes; pass `TUX_ADMIN_USER` / `TUX_ADMIN_PW`. They deliberately
do **not** read `first-admin-password.txt`, because that file stops matching the
moment anyone changes the password and the test then fails for a reason that has
nothing to do with what it is testing.

All four put back whatever they break, including on the way out of a failure —
a half-restored server is a worse outcome than an untested row. They are also
**repeatable**: `upgrade-test.sh` used to pass only against a virgin database,
because it left migration 5 applied and 0.1.1 installed, so its second run
failed in four places that read exactly like product regressions. It now
restores both first. If you add a suite here, run it twice before believing it.

### The graphical login

`gdm-login-test.sh` needs a guest built with `--graphics vnc` instead of
`--graphics none`, and `gdm` installed. It types at the greeter through
`virsh send-key --codeset linux` and captures `virsh screenshot` at each step —
from outside, because that is the only honest way: `xdm_t` is entered when
systemd starts gdm, and a PAM conversation run from a root shell inside the
guest is `unconfined_t`.

The greeter is put into a known state first by setting
`org.gnome.login-screen disable-user-list` in gdm's **dconf** database, which
turns the greeter into a bare username field. Three attempts at navigating the
default user list failed in three different ways, and the last of them was the
useful one:

- `/etc/passwd` says two local accounts, AccountsService says two, the greeter
  draws one — it hides the passwordless cloud-init account. The number of
  `DOWN` presses that reaches "Not listed?" is not knowable from outside.
- The list **grows**: AccountsService caches a central user after her first
  login, so `mary` appeared on the greeter by her full name ("Mary Chen", read
  from the GECOS field our NSS module serves) and the navigation that worked
  once selected the local admin the next time — typing her password into a
  different account.
- `disable-user-list` in `/etc/gdm/custom.conf` is widely repeated and has no
  effect on current GNOME. Writing it there and grepping the file back produced
  a confident PASS while the greeter went on drawing the list.

The setting is restored on exit. Screenshots land in `TUX_SHOT_DIR`
(default `/tmp/sd-gdm-shots`) and are worth looking at when a run fails — all
three navigation failures above were diagnosed from them in seconds.

Verified to fail, which for this test is not a formality: it drives a real
screen and would otherwise be easy to write as a suite that passes without
logging anyone in. `TUX_PASSWORD=wrong tests/vm/gdm-login-test.sh` reports four
failures and exits 1. An earlier version did not — it asserted "gdm's PAM stack
opened the session" against the whole journal, and reported PASS by matching a
successful login from an hour before, while every other check around it failed.
Anything asserted against an append-only log is scoped to the run: the audit-log
offset for AVC denials, `--since` for the journal.

## Defects these tests found

### SELinux — all five invisible to the container suite

1. **`sudo_t` does not exist.** The policy `require`d it, so the module failed to
   load *entirely* — leaving the machine with no policy at all rather than a
   partial one. Fedora creates sudo domains per role from a template
   (`staff_sudo_t`, `sysadm_sudo_t`, …) under the `sudodomain` attribute.
2. **`%post` swallowed that failure.** `semodule -i ... 2>/dev/null || :` meant
   the install succeeded in silence with no policy loaded.
3. **The file context named `/usr/sbin/tuxdom-agent`.** Fedora 42 merged
   `/usr/sbin` into `/usr/bin`, so the rule never matched the file that was
   actually there and the binary kept `bin_t`.
4. **`NoNewPrivileges=yes` blocked the domain transition.** With the label
   finally correct, the agent still ran as `init_t`: under NNP the kernel refuses
   a transition unless the policy permits it explicitly
   (`init_nnp_daemon_domain`). Nothing was denied and nothing looked wrong — the
   daemon simply ran unconfined. This is the only one that fails **open**.
5. **No file transition for home directories.** Granting `create` on
   `user_home_dir_t` is not enough; with no transition the kernel tries to create
   the directory as `home_root_t` and denies it, so a central user's first login
   produced no home directory.

Each of 1, 3 and 4 alone was sufficient to make the entire module a no-op.

### Debian

6. **`emergency_admin_exists()` only looked for `wheel`.** Debian has no such
   group — it uses `sudo` — so `join` would have refused to run on every Debian
   machine, reporting that a perfectly good administrator account did not exist.

### Server packaging

The server package was likewise built and exercised on a clean VM (`sd-server`),
which is the only way to find any of these:

7. **XML forbids `--` inside a comment.** Ordinary prose in `server.xml` used it,
   and Tomcat refused to parse the file: a server that installs cleanly and then
   will not start. The build now validates `server.xml` and rejects `--` in a
   comment, because the failure otherwise lands on someone else's machine.
8. **`application.ini` has no inline comments.** `DatabasePassword = "..."  #
   GENERATED` made the comment part of the password. Kiss treats a line as a
   comment only when it *starts* with `#`. The symptom is a server that starts,
   deploys, and reports it cannot reach a database that is running and correctly
   configured. `setup` now reads the password back out of the file it wrote and
   proves it works before starting anything.
9. **The certificate named only the FQDN.** Enrollment does not check the
   hostname, but the pinned connection afterwards uses `VERIFYHOST=2` — so a
   computer joined by IP address would enrol successfully and then fail every
   check-in. The generated certificate now carries every local address as a SAN.
10. **RPM's dependency generator turned `%attr` into `user(tuxdom)`**,
    which nothing provided, so the package would not install at all. Declaring
    the account in `sysusers.d` both creates it and satisfies the generator.

### Ubuntu

11. **`unix_chkpwd` could not reach the agent.** Ubuntu confines it; Debian ships
    the same profile unenforced. `unix_chkpwd` is the setuid helper `pam_unix`
    uses to check a password, and it resolves the account first — which loads
    our NSS module, which connects to `/run/tuxdom/nss.sock`. Denied,
    the module returns UNAVAIL and **every** authentication path fails at once:
    ssh, su, sudo, cron and logind, six of eight vectors. Nothing in the logs
    mentions tuxdom; the symptom is "Authentication failure" for a user
    who plainly exists.

    Fixed by shipping `/etc/apparmor.d/local/unix-chkpwd`, the extension point
    the distribution's own profile ends by including. Both the normal and the
    `attach_disconnected` path forms are needed, which is how the denial
    actually appears in the audit log. This is the direct counterpart of
    `client/selinux/tuxdom.te`: the same statement, to a different
    mandatory access control system.

    The suite now asserts it, and the assertion is verified to fail when the
    override is removed.
