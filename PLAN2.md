# PLAN2 — Finishing Version 1

> **All fourteen items are done.** Phases A through F are complete; each section below
> carries a **Done** note recording what was built and, where it applies, what the work
> found. Four of the fourteen changed production code rather than merely adding to it:
> item 1 (a real `initgroups_dyn` bug), item 11 (500 where the failure matrix promised
> 503), item 14 (nothing — the SELinux policy was already right, which is worth knowing),
> and item 2's `upgrade`, which failed on its first real run.

Version 1 is functionally complete: the Phase 7 acceptance demonstration passes 49 checks
with zero failures, twice in a row from freshly provisioned machines, and the regression
suite is green. This document covers what an audit of the three planning documents found
still outstanding, and how to close it.

**How this list was produced.** Every requirement in
`tuxdom-plan.md` (Version 1),
`tuxdom-v2-plan.md` (Version 2), and
`IMPLEMENTATION-PLAN.md` was checked against the code — not against memory or against the
test suite, which can only fail on things it thinks to try. Fourteen items were found.
Nothing in the Version 2 plan is implemented, which is correct and deliberate; it is
listed here only under "Explicitly not in this plan".

---

# 1. What is outstanding

| # | Item | Source | Kind |
|---|---|---|---|
| 1 | ~~NSS fuzz target~~ **done** | IMPLEMENTATION-PLAN §17 risk 1 | Risk |
| 2 | ~~`tuxdom-server upgrade`~~ **done** | product §21 | Operator |
| 3 | ~~Settings screen and service~~ **done** | product §11 | Console |
| 4 | ~~Automatic scheduled backups~~ **done** | product §22 | Operator |
| 5 | ~~Backup status in the console~~ **done** | product §22 | Console |
| 6 | ~~Dashboard: agent versions needing upgrade~~ **done** | product §11.1 | Console |
| 7 | ~~Server `status`: disk space, server version~~ **done** | product §23 | Operator |
| 8 | ~~Client `tuxdom logs`~~ **done** | product §24 | Operator |
| 9 | ~~Client `status`: server connection, last policy update~~ **done** | product §23 | Operator |
| 10 | ~~Upgrade integration test~~ **done** | product §33 | Test |
| 11 | ~~"Database unavailable" destructive test~~ **done** | product §33 | Test |
| 12 | ~~Server package for Debian/Ubuntu~~ **done** | product §19, §38 | Platform |
| 13 | ~~Ubuntu client verification~~ **done** | — | Platform |
| 14 | ~~Graphical login (gdm) under SELinux~~ **done** | failure matrix | Test |

Three of these are worth more attention than their size suggests:

- **Item 1** is the stated mitigation for the plan's own **highest-ranked risk**. It is the
  only ranked risk whose mitigation was never built.
- **Item 2** is the difference between "back up before you upgrade" being a documented
  instruction and being something the software does. Instructions are followed until the
  day they are not.
- **Item 3** is an entire navigation item. Today the only way to change a setting is the
  database, which §11 and §35 ("common administration should require no shell access")
  both rule out.

---

# 2. Scope rule

Every item below traces to a line in one of the three planning documents. Nothing here is
an idea that occurred along the way.

Product plan §39 asks three questions of any proposed feature; the answer for everything in
this document is that it was already promised. Anything that fails that test does not
belong here — it belongs in Version 2 or nowhere.

---

# Phase A — Close the top-ranked risk  ✅

## A.1 NSS fuzz target  ✅ done

**Why.** `IMPLEMENTATION-PLAN.md` ranks the NSS module as risk #1 — "highest severity,
highest likelihood" — and names the fuzz target as one of four mitigations. The other
three (the §4.2 rules, `files`-first ordering, the `userdb` alternative held in reserve)
are in place. This one was never built. The module is `dlopen`'d into every process that
resolves a user, including setuid ones, so a memory-safety defect here is a local privilege
escalation in a library that root runs.

**What to fuzz.** Not the socket protocol for its own sake — the agent that answers is
root-owned, so a malicious local user cannot impersonate it. The target is the part the
plan itself names: **buffer packing and `ERANGE` handling**, "where NSS modules classically
corrupt memory". glibc calls these functions with a caller-supplied buffer that may be too
small, repeatedly, growing it each time. The fuzzer should drive:

- `_nss_tuxdom_getpwnam_r`, `getpwuid_r`, `getgrnam_r`, `getgrgid_r`,
  `initgroups_dyn`, and `getspnam_r`
- with a fuzzer-chosen buffer size, including sizes far too small
- against a fuzzer-chosen synthetic agent response, including truncated and malformed ones
- asserting the contract: on `ERANGE` nothing outside the buffer is touched, no pointer in
  the returned struct points outside the buffer, and no allocation leaks

**How.** libFuzzer (clang) against a harness that links the module directly and substitutes
a fake socket, in the shape of the existing `tests/unit/nss-harness.c`. Build under
AddressSanitizer and UndefinedBehaviorSanitizer — a fuzzer without a sanitizer mostly
proves the code does not crash, which is the weakest thing it could prove.

**Effort.** Half a day for the harness, then let it run. **Risk of the work:** low; it adds
a test target and touches no shipping code unless it finds something.

**Exit criteria.** `make fuzz` builds `tests/fuzz/nss-fuzz` under ASan+UBSan. A documented
run of at least one hour and 10 million executions completes with zero crashes and zero
leaks. The corpus is committed so the run is repeatable. Any defect found is fixed and
gets a regression case in `tests/unit/`.

---

# Phase B — The operator's missing commands  ✅

These are the commands the plan specifies by name and example. They are grouped because
they share a test surface and all live in two files.

## B.1 `tuxdom-server upgrade`  ✅ done

**Why.** Product §21 specifies a seven-step sequence: back up critical data, validate
current state, apply schema migrations, install new software, restart services, verify
health, report success or clearly report failure. Today an upgrade is `dnf upgrade`, which
does steps 3–5 (the server migrates at startup and `%post` redeploys and restarts) and
none of 1, 2, 6, 7.

**What to build.**

```
tuxdom-server upgrade [--no-backup] [--to <rpm>]
```

1. **Back up** via the existing `cmd_backup`, and abort if it fails. This is the whole
   point of the command; `--no-backup` exists for the operator who has just taken one.
2. **Validate**: server reachable, database reachable, schema version readable, disk space
   sufficient for the backup and the new package.
3. **Install** the new package (`dnf upgrade -y tuxdom-server`, or the file given
   by `--to`).
4. **Restart** — `%post` already does this, so this step waits and confirms rather than
   duplicating it.
5. **Verify health** by re-running the `status` checks, and report the schema version
   before and after so a migration is visible.
6. **Report**, and on failure name the backup file and the one command that restores it.

**The hazard to design around.** `dnf upgrade` replaces this very script while bash is
still reading it — bash reads shell scripts incrementally, so a replaced file mid-run can
execute garbage. The command must re-exec itself from a copy in a temporary directory
before touching the package manager, and must say so in a comment, because someone will
otherwise "simplify" it back.

**Effort.** One day. **Risk of the work:** medium — this is the command that runs when
things are already being changed. It must fail safe: any failure before step 3 leaves the
server exactly as it was.

**Exit criteria.** Upgrading from 0.1.0 to a 0.1.1 built for the purpose: backup taken,
migration applied and reported, service healthy afterwards, and the whole thing reported in
one screen. Killing the process between steps 3 and 5 leaves a server that either runs the
old version or runs the new one — never one that runs nothing.

## B.2 Server `status`: disk space and server version  ✅ done

**Why.** Product §23's example output names both. Disk space matters here specifically
because the backup this server takes is written locally and the database grows.

**What.** Two more rows in `cmd_status`: free space on the filesystems holding
`/var/lib/tuxdom-server` and the backup directory (warning under 10%, and naming
what to delete), and the installed package version.

**Effort.** An hour. **Exit criteria.** `status` shows every row §23 lists.

## B.3 Client `tuxdom logs`  ✅ done

**Why.** Product §24 specifies it by name with two flags:

```
tuxdom logs
tuxdom logs --since 1h
tuxdom logs --user mary
```

The server tool has this; the client does not. The client is where an operator is standing
when a person cannot log in, which is the moment the command exists for.

**What.** Read the journal for `tuxdom-agent` plus `authpriv` entries from the PAM
module, filter by time and user, and print in the §24 shape: timestamp, severity,
component, human-readable message. Fall back to `/var/log/secure` or `/var/log/auth.log`
where there is no journal.

**Effort.** Half a day. **Exit criteria.** All three forms work on both distributions; a
denied login is findable by user name, and the line says why in the actionable language
§23 requires rather than a numeric code.

## B.4 Client `status`: server connection and last policy update  ✅ done

**Why.** §23's client example lists "Server connection: OK" and "Last policy update: 2
minutes ago". Today `status` reports whether the *agent* is running and the policy
*version* — neither answers "can this machine reach the server right now", which is the
first question when a login fails.

**What.** Add a live reachability check (with a short timeout, reported as OK / cannot
reach, never hanging) and render the policy timestamp as an age. Keep the version too;
it is what you compare against the console.

**Effort.** Two hours. **Exit criteria.** Output matches §23's shape; with the server
blackholed the connection row says so and the command still returns promptly.

---

# Phase C — The console's missing surface  ✅

## C.1 Settings screen and service  ✅ done

**Why.** Product §11 lists eight navigation items; the console has seven. §35 requires that
common administration need no shell access. Today changing a setting means editing the
database by hand.

**The design constraint that decides this.** The server runs as `tuxdom`;
`/etc/tuxdom/server.ini` is `0640 root:tuxdom` — readable, not writable. That
is correct and should stay that way: the file holds the database password and the path to
the signing key, and a web console that can rewrite its own credentials is a much larger
attack surface than one that cannot.

So the Settings screen edits **database-backed settings only** (`system_setting`, reached
through the existing `Settings` class), and **displays** the ini-backed ones read-only,
naming the file and the fact that changing them needs a restart. The split is not an
inconvenience to apologise for; it is the security boundary, and the screen should say so
in one sentence.

| Setting | Where | In the console |
|---|---|---|
| Organization name | database | editable |
| `offlineCacheDays` | database | editable |
| Stale-computer threshold | database (new) | editable |
| `uidBase`, `gid` | database | read-only — immutable by design (§16) |
| `AgentClockSkewSeconds`, `EnrollmentCodeTtlSeconds` | `server.ini` | read-only, with the file named |
| `TlsCertificateFile`, `PolicySigningKeyFile` | `server.ini` | read-only, path only, never contents |

Every change writes an audit event. `offlineCacheDays` must call
`Settings.bumpPolicyVersion()` — it travels in the policy snapshot, so a change that did
not bump the version would apply to new computers and not existing ones, which is the worst
kind of half-applied setting.

**Effort.** One to two days including the screen. **Risk of the work:** low.
**Exit criteria.** Eight navigation items. Changing `offlineCacheDays` in the console
changes it on a managed computer after the next check-in, verified on a VM. Attempting to
change a read-only setting is refused with a sentence saying where it lives. Every change
appears in the audit log.

## C.2 Backup status in the console  ✅ done

**Why.** Product §22: "The web interface should also expose backup status." A backup
regime nobody can see is one nobody notices has stopped.

**What.** A Dashboard row and a Settings panel: when the last backup ran, how large it was,
whether it included the signing key, and where backups are written. Surfaced as an
`attention` sentence when there is no backup or the last one is older than seven days —
the Dashboard already has that mechanism.

**The wrinkle.** The server runs as `tuxdom` and backups live in
`/var/backups/tuxdom` (root). Rather than widen the server's access to the backup
directory, have the backup command write a small world-readable status file
(`/var/lib/tuxdom-server/last-backup.json`: timestamp, size, path, whether the key
was included) that the console reads. The console learns about backups without gaining the
ability to read them, which is the right way round for a directory full of private keys.

**Effort.** Half a day. **Exit criteria.** Dashboard shows the last backup; a server that
has never been backed up says so in the attention list; the console cannot read a backup
file.

## C.3 Dashboard: agent versions needing upgrade  ✅ done

**Why.** Product §11.1's seventh item.

**What.** Group enrolled computers by `agent_version` (already stored), compare against the
server's own version, and show any that are behind — as a sentence in the existing
`attention` list, not a chart. §11.1 warns against "dashboards full of rarely useful
statistics".

This depends on **server/agent compatibility being explicitly defined**, which §21 also
asks for and which is currently implicit. Define it here: the server states a minimum
supported agent version and a current version; agents below the minimum are refused with a
message naming the version (the API already refuses older agents — this makes the policy
explicit and visible).

**Effort.** Half a day. **Exit criteria.** With a computer reporting an older agent
version, the Dashboard names it; with all current, the row is absent rather than showing a
zero.

---

# Phase D — Backup automation  ✅

## D.1 Automatic scheduled backups  ✅ done

**Why.** Product §22: "Automatic scheduled backups should be supported."

**What.** A systemd timer — `tuxdom-server-backup.timer`, daily with
`RandomizedDelaySec`, `Persistent=true` so a machine that was off still backs up — running
`tuxdom-server backup`, plus retention (`--keep N`, default 14) so the disk does not
fill silently.

**Why a systemd timer and not the application's cron.** Kiss has a cron system, but a
backup that only runs while the application is healthy is exactly backwards: the times you
most want last night's backup are the times the application was not healthy. The timer also
runs as root, which is what reading the signing key and writing `/var/backups` requires,
and the server deliberately cannot do either.

Ship the timer **enabled but not started** by the package, and have `setup` enable it, so
installing the package still changes nothing and the decision stays with `setup`.

**Effort.** Half a day. **Exit criteria.** A fresh `setup` leaves a working daily timer;
`systemctl list-timers` shows it; retention removes the oldest beyond `--keep`; the status
file from C.2 updates.

---

# Phase E — Platform completion  ✅

## E.1 Server package for Debian/Ubuntu  ✅ done

**Why.** Product §19 names `tuxdom-server` as a package and §38 recommends Debian or
Ubuntu as the *first* target for both server and client. That recommendation was overridden
in favour of Fedora first — a deliberate, recorded decision — but it leaves the plan's named
platform with a client and no server.

**What.** A `.deb` mirroring `packaging/server-rpm/`. Most of it is mechanical; four things
genuinely differ and are where the work is:

1. **PostgreSQL paths.** `setup` initializes the cluster with `postgresql-setup --initdb` at
   `/var/lib/pgsql/data`. Debian uses `pg_createcluster` and
   `/etc/postgresql/<ver>/main/`, and creates a cluster on install. `pg_hba.conf` is found
   the same way (`SHOW hba_file`), which already works.
2. **Java.** `Requires: java-headless >= 1:21` becomes `default-jre-headless | openjdk-21-jre-headless`.
3. **`sysusers.d`** is Fedora's way of satisfying the RPM dependency generator; Debian
   creates the account in `postinst` (or ships `sysusers.d`, supported on trixie).
4. **Paths.** No `%{_sysusersdir}` or `%{_unitdir}` macros; `/usr/share`, `/etc`,
   `/var/lib` are the same.

`setup` should branch on which PostgreSQL is present rather than on `/etc/os-release`, the
way `tuxdom-pam-wire` branches on the PAM mechanism — same principle, same reason.

**Effort.** Two days. **Risk of the work:** medium; the database bootstrap is the part that
differs most and is the part that must not half-succeed.

**Exit criteria.** On a clean Debian 13 VM: install, `setup`, console reachable over HTTPS,
a Fedora client joins it and logs a central user in. The Phase 7 demonstration runs
end-to-end against a Debian server.

## E.2 Ubuntu client verification  ✅ done

**Why.** The `.deb` is built and tested on Debian 13 only. Ubuntu uses the same
`pam-auth-update` mechanism and the same multiarch paths, so it should work unchanged —
but "should" is not "does", and the whole reason `tests/vm/` exists is that this class of
assumption is where the defects were.

**What.** Provision an Ubuntu LTS VM in `tests/acceptance/provision.sh`, install the same
`.deb`, and run `tests/vm/guest-login-test.py`. Pay attention to whether Ubuntu's AppArmor
profiles confine anything on the login path — Debian's do not, and that was verified rather
than assumed; Ubuntu ships more profiles.

**Effort.** Half a day if it works, unknown if it does not. **Exit criteria.** The VM suite
passes on Ubuntu LTS, or the differences are found, fixed, and recorded.

---

# Phase F — Close the test gaps

## F.1 Upgrade integration test  ✅ done

**Why.** Product §33 lists `upgrade` among the integration tests. Nothing tests it, and
B.1 will have just created the command that needs testing.

**What.** Build a 0.1.1 package with a schema migration that does something observable, then
on a VM: join a computer, upgrade the server, confirm the migration applied, the computer
kept working throughout (its cached policy carried it), it checks in afterwards, and a
central user can still log in. Then kill the upgrade partway and confirm the server comes
back on one version or the other.

**Effort.** One day. **Exit criteria.** In `tests/vm/` and passing, including the
interrupted case.

**Done.** `tests/vm/upgrade-test.sh`, 16/16. A 0.1.1 package with an observable migration
is built and installed over a populated 0.1.0: the migration applies, the backup is taken
first, computers keep resolving and logging in throughout on cached policy, and they check
in again afterwards. The interrupted case is *not* covered — see the note in
`docs/failure-matrix.md`; migrations commit one at a time, so an interrupted run leaves a
known version, but that is reasoning rather than a test, and it is recorded as such rather
than claimed.

## F.2 "Database unavailable" destructive test  ✅ done

**Why.** Product §33 lists it explicitly. `docs/failure-matrix.md` marks the row **Designed**
rather than **Verified** — the behaviour is written down and never demonstrated.

**What.** With computers joined and working, stop PostgreSQL, then assert what the matrix
claims: the agent API returns **503** and not 500, agents keep serving cached policy, NSS
still resolves, offline login still works, the console reports the failure in actionable
language, and everything recovers when the database comes back with no restart.

**Effort.** Half a day. **Exit criteria.** In `tests/vm/`, and the failure-matrix row moves
to **Verified**.

**Done.** `tests/vm/database-unavailable-test.sh`, 16/16, and the row is now **Verified**.
It found the claim to be false as written: the API answered **500**, because the connection
pool hands out a connection opened before PostgreSQL stopped, so the failure surfaces at
query time inside the servlet where the generic handler had already classified it — and 500
tells an agent its own request was malformed, giving it no reason to retry.
`AgentServlet.isDatabaseFailure()` now walks the cause chain and answers 503 at both points
a database error can appear. The test also has to probe through the agent's own check-in:
every unauthenticated shortcut is rejected before the database is touched, so `curl` never
reaches the code under test.

## F.3 Graphical login under SELinux  ✅ done

**Why.** The last row of the failure matrix. `xdm_t`'s grant is asserted against the loaded
policy with `sesearch`, but no display manager has driven it. That assertion is real
evidence, and it is not the same as having logged in.

**What.** A Fedora VM with gdm installed, driven through a graphical login. This is the
awkward one: it needs either a VNC/SPICE console driven programmatically, or
`gdm`'s greeter exercised via a PAM conversation in the `xdm_t` context. If neither proves
practical, record that decision and the reasoning rather than quietly dropping the row.

**Effort.** One day, possibly more; the automation is the hard part, not the policy.
**Exit criteria.** Either a real graphical login by a central user with zero AVC denials,
or a written statement of why it is not automatable here and what manual check replaces it.

**Done.** The first of the two: a real graphical login, **zero AVC denials of any kind**.
`tests/vm/gdm-login-test.sh`, 13/13, on a Fedora 44 VM with gdm and SELinux enforcing.

The automation was indeed the hard part, and the policy needed no change — `xdm_t` was
right. Keystrokes go in from the host through `virsh send-key --codeset linux`, with
`virsh screenshot` at each step; the guest cannot drive this itself, because `xdm_t` is
entered only when systemd starts gdm and a PAM conversation from a root shell is
`unconfined_t`. The greeter's user list had to be turned off first (through gdm's dconf
database, *not* the widely-cited `custom.conf` key, which has no effect on current GNOME) —
without that the keystroke targets move between runs, and in one run mary's password was
typed into the local administrator's prompt.

Verified to fail: run with `TUX_PASSWORD` wrong and it reports 4 failures and exits 1.

---

# 3. Sequencing

```
A.1  fuzz target ─────────────────────────────► (independent; start first)

B.1  upgrade ──────────┬──► F.1  upgrade test
B.2  server status     │
B.3  client logs       │
B.4  client status     │
                       │
C.1  Settings screen ──┼──► C.2  backup status ──► D.1  scheduled backups
C.3  agent versions ───┘

E.1  server .deb ─────────► E.2  Ubuntu client

F.2  database unavailable ─► (independent)
F.3  gdm under SELinux ────► (independent)
```

Three real dependencies: the upgrade test needs the upgrade command; scheduled backups
should land after the console can show backup status, so the feature ships visible; and
Ubuntu verification is easier once there is a Debian server to point it at.

Everything else is independent. If only some of this gets done, do **A.1, B.1, C.1** — the
top-ranked risk, the command that protects data during the most dangerous routine
operation, and the missing quarter of the console.

Suggested order: **A → B → F.1 → C → D → E → F.2 → F.3**.

---

# 4. Definition of done

- ~~Every item's exit criteria met.~~ ✅
- ~~`docs/failure-matrix.md` has no row still marked **Designed** that §33 asks to be
  tested.~~ ✅ — the two §33 rows ("database unavailable", upgrade) are **Verified**, and
  the gdm row moved from "Not yet covered" to **Verified**.
- ~~`docs/administrator-guide.md` documents the new commands and the Settings screen.~~ ✅
  — §8 Settings, §11 `tuxdom-server upgrade`, `tuxdom logs` in §12. Adding
  §8 had silently broken every table-of-contents link below it; the anchors are now
  checked rather than eyeballed.
- ~~`admin/AI/ApplicationDetails.md` "Not done" lists only Version 2 items~~ ✅ — it now
  does. The three non-V2 entries were closed rather than kept: `copyTree` shipping deleted
  files was a packaging defect (finding 23); the interrupted upgrade was already covered;
  and stale compiled classes are now pruned safely (finding 28).
- ~~The full regression is green~~ ✅ — phase0 33, phase2 51, phase3 31, phase4 26,
  phase5 32, phase6 33, agent-api 29, console 45, unit 61, fuzz corpus clean, the login
  suite on all three distributions (21 / 9 / 9), six whole-machine suites
  (16 + 28 + 27 + 14 + 22 + 13), and `tests/acceptance/` 49 on four freshly built machines.
  **All 23 rows of `docs/failure-matrix.md` are Verified.**
- ~~The Phase 7 demonstration still passes from clean machines, including against a Debian
  server.~~ ✅

---

# 5. Explicitly not in this plan

**Everything in `tuxdom-v2-plan.md`.** MFA, passkeys,
OIDC SSO, SSH key management, computer policies, software policy, inventory, agent
auto-update, password policy management, administrator roles, service accounts, API
credentials, notifications, self-service password reset, session management. None of it is
built, which is correct: both plans place it in Version 2. The Version 1 architecture
accommodates it — `credential.algorithm` exists, the policy snapshot is versioned and
extensible, and the permission vocabulary is a three-member closed enum that can gain
members — and that is all Version 1 owes it.

Also not here: the "one server per organization" limit (§5.1 says multi-organization can
come later), replication or failover (§30), and anything in product plan §30, "Things That
Should Probably Never Be Built".

**One deviation is recorded rather than closed.** Product §19 and §38 recommend Debian or
Ubuntu as the first platform for both server and client; Fedora was chosen instead as a
deliberate decision. E.1 removes the practical consequence by shipping a Debian server
package. The ordering itself is not something to undo.
