# Tuxdom — Failure Matrix (Version 1)

The product plan (§25) requires that for each failure the system defines expected
behavior, security implications, the administrator-visible error, and the recovery
procedure. This is that document, filled in against the code as built.

The organizing principle throughout: **fail closed on authorization, fail safe on
availability.** If we cannot determine whether someone is allowed in, they are not. If our
own software is broken, local accounts must still work.

Status column: **verified** means an automated test exercises it and is passing;
**designed** means the behavior is implemented but not yet under test. Where a row is only
partly covered it says so and names the uncovered half, because a row that reads "verified"
on the strength of a test for its easier claim is worse than one that reads "designed".

---

## Client-side failures

### The central server is unreachable

| | |
|---|---|
| **Behavior** | NSS lookups are unaffected — they are answered entirely from the cached signed policy, with no network call. Authentication falls back to the offline cache for users who have previously authenticated online on that machine. |
| **Security** | A user disabled centrally keeps working until reconnect or cache expiry (default 14 days). Bounded and accepted; see the threat model. |
| **Administrator sees** | `tuxdom status` reports `Agent: running` with a stale policy version. On the console, the computer stops appearing online. |
| **Recovery** | Automatic on reconnect. |
| **Status** | **Verified** — `phase6` points the agent at a dead address and asserts all three: identity still resolves, a previously authenticated user still signs in, the local administrator is unaffected. `phase4` covers cache expiry and purge-on-reconnect; `database-unavailable-test.sh` covers the same client behaviour with the server up but its database gone. |

### The agent is not running

| | |
|---|---|
| **Behavior** | The PAM module returns `PAM_AUTHINFO_UNAVAIL` — never success. NSS returns `NSS_STATUS_UNAVAIL`, so glibc falls through to the next source. `pam_localuser` short-circuits account management for local accounts. The synthetic sudo group resolves empty, so no central user has sudo. |
| **Security** | Fails closed. No central login, no central sudo. |
| **Administrator sees** | `Agent: NOT RUNNING (systemctl status tuxdom-agent)`, and the PAM module logs an actionable line to `authpriv`. |
| **Recovery** | `systemctl restart tuxdom-agent` |
| **Status** | **Verified** — lockout canary |

### The cached policy file is corrupted or its signature is invalid

| | |
|---|---|
| **Behavior** | Rejected at load. The signature is checked *before* the JSON is parsed. A corrupt file means no central users resolve; the previous good policy is retained in memory if the agent is already running. |
| **Security** | Someone who can write the file cannot grant themselves an account or sudo. |
| **Administrator sees** | Agent logs that the signature did not verify. |
| **Recovery** | Automatic — refetched at the next check-in. |
| **Status** | **Verified** — lockout canary (corrupted policy) |

### The machine key is corrupted or deleted

| | |
|---|---|
| **Behavior** | All signed requests fail; the agent cannot check in or authenticate. Local accounts unaffected. |
| **Security** | Fails closed. |
| **Administrator sees** | Check-in failure logged with the HTTP status and body. |
| **Recovery** | `tuxdom leave` then re-join. |
| **Status** | **Verified** — lockout canary (corrupted machine key) |

### The machine has been revoked on the server

| | |
|---|---|
| **Behavior** | Signed requests return 403 with `revoked: true`. The agent logs the revocation. |
| **Security** | Immediate central cutoff for new online authentications. Cached credentials remain until purged — a revoked *machine* is a weaker signal than a disabled *user*, and the machine may be stolen, so the operational answer is to disable the affected users too. |
| **Administrator sees** | "This computer's access has been revoked." |
| **Recovery** | Re-enroll with a new code. |
| **Status** | **Verified** — API test |

### The client clock is wrong by more than 60 seconds

| | |
|---|---|
| **Behavior** | Every signed request is rejected. NSS and offline authentication still work from cache. |
| **Security** | Preserves the replay window. |
| **Administrator sees** | "The computer's clock is off by N seconds, which is more than the 60 seconds allowed. Enable time synchronization on that computer." — the error names the cause and the fix. |
| **Recovery** | Enable NTP (`timedatectl set-ntp true`). |
| **Status** | **Verified** — API test |

### The offline cache is corrupted

| | |
|---|---|
| **Behavior** | Malformed lines are skipped. A user with no parsable entry cannot authenticate offline; online authentication is unaffected and rewrites the entry. |
| **Security** | No stale grant survives corruption. |
| **Administrator sees** | Nothing until an offline login fails. The console's "this computer holds credentials" answer is derived from the cache's *contents*, so a cache that is empty or no longer decrypts reports honestly rather than by file size. |
| **Recovery** | Automatic on next online login. |
| **Status** | **Verified** — `tests/unit/cache-test.c` drives all three claims against a validly encrypted cache whose contents are damaged: the unparsable entry is refused offline, other users still verify, and one online sign-in repairs it. `phase6` covers the whole-file corruption case. Verified to fail: treating a malformed entry as a successful login breaks it. |

### `join` is interrupted or fails partway

| | |
|---|---|
| **Behavior** | Any failure after the first file is written triggers `rollback_join()`: authselect is reverted, and the config, key, certificate, policy, and cache are removed. The command returns non-zero. |
| **Security** | The machine is never left half-configured. |
| **Administrator sees** | "Everything this command changed has been undone; local logins are unaffected." |
| **Recovery** | Automatic; re-run `join`. |
| **Status** | **Verified** — `tests/vm/join-rollback-test.sh` makes the PAM wiring step fail (the client's own comment calls it "the last and riskiest step", so every file join writes already exists when it fails) and asserts all five files are gone, the agent is not left enabled, `nsswitch.conf` carries no trace, the local administrator can still log in, and a retry then succeeds. |

The injection replaces the wiring tool with one that exits non-zero on `enable` and still
works on `disable`, so the rollback itself is not the thing being broken. The suite also
asserts the run *reached* that step — an earlier version passed every rollback check
against a `join` that had died at its enrollment-code prompt without writing anything.

### The user removes the emergency local administrator

| | |
|---|---|
| **Behavior** | `join` refuses to run at all without a local `wheel` member with a real shell. After joining, nothing stops an administrator from deleting the account. |
| **Security** | This is the one self-inflicted lockout the software cannot prevent. |
| **Administrator sees** | `join` prints the account name and "Do not remove this account. It is this computer's recovery path." |
| **Recovery** | Single-user mode: `authselect select local --force`, reboot. |
| **Status** | **Verified** — join refuses without a local admin |

---

## Authentication failures (Version 2)

### A user abandons MFA enrollment halfway

| | |
|---|---|
| **Behavior** | Nothing changes. A credential exists from the moment enrollment starts, so the secret is stable while the user photographs a QR code, but it is not a second factor until a code from it has been proved to work. |
| **Security** | The account is exactly as protected as it was; no factor is half-installed. |
| **Administrator sees** | Nothing; the user simply is not enrolled. |
| **Recovery** | Start again. A new attempt issues a fresh secret, so a photographed-and-discarded QR code is worthless. |
| **Status** | **Verified** — `tests/api/mfa-test.sh` |

### MFA is required for administrators, and no administrator has enrolled

| | |
|---|---|
| **Behavior** | The sign-in **completes** and the console is told to insist on enrollment. It is not refused. |
| **Security** | Deliberately fail *safe*, not fail closed. This is availability, not authorization: refusing would lock the organization out of the very console it needs in order to turn the requirement back off, and there would be no way in at all. |
| **Administrator sees** | A prompt to enrol rather than a rejection. |
| **Recovery** | Enrol, or set the requirement back to OPTIONAL. |
| **Status** | **Verified** — `tests/api/mfa-test.sh` asserts the account can still sign in and is told to enrol |

### A user loses their authenticator

| | |
|---|---|
| **Behavior** | Any of their ten recovery codes signs them in, in the same box as a six-digit code — a person who has lost their phone should not have to know which kind of secret they are holding. Each code works exactly once. |
| **Security** | Codes are hashed like passwords and never retrievable. Exhausting them is its own audit event, so an administrator can see it coming rather than hear about it on the phone. |
| **Administrator sees** | `RECOVERY_CODE_USED` with the number remaining, and `RECOVERY_CODES_EXHAUSTED` at zero. |
| **Recovery** | Recovery codes, then an administrator reset — which is audited with the administrator's name, because it turns a protected account back into a password-only one. |
| **Status** | **Verified** — `tests/api/mfa-test.sh` |

### A code is seen by someone else

| | |
|---|---|
| **Behavior** | A code works once. The step it matched is recorded, and any code at or before that step is refused for the rest of its window. |
| **Security** | Without this, six digits seen over a shoulder, in a log, or in a screen share stay usable for up to a minute. |
| **Status** | **Verified** — `tests/api/mfa-test.sh` replays a code and `tests/unit/totp-test.sh` covers the window arithmetic |

### The console has two login doors

| | |
|---|---|
| **Behavior** | Kiss's own `Login` cannot ask for a second factor — returning null from it makes the framework replace the whole response with "Invalid login", taking any challenge with it — so the application owns `services/Mfa.beginLogin`. Kiss's door **refuses** a password-only sign-in for an enrolled account rather than merely being the door the console does not use. |
| **Security** | Two doors into the same room is how a bypass happens. Both call `ConsoleAuth`, so the password, enabled and administrator rules have exactly one copy and cannot drift apart. |
| **Status** | **Verified** — `tests/api/mfa-test.sh` tries the framework's door directly and asserts it issues no session |

### The server cannot be reached and a user must log in to their computer

| | |
|---|---|
| **Behavior** | Unaffected. **MFA governs the console, not workstation login.** |
| **Security** | A time-based code cannot be checked by a machine that cannot reach the server, and checking it locally would mean shipping the shared secret to every computer a person might use — which would make a stolen laptop worse, not better. Requiring a second factor therefore never stops anyone logging in to the machine in front of them. |
| **Status** | **Verified** — by construction and by the V1 offline rows, which are unchanged |

### An upgrade introduces administrator roles

| | |
|---|---|
| **Behavior** | Every existing administrator becomes a System Administrator, so behaviour across the upgrade is unchanged. On a fresh installation `Bootstrap` gives the first administrator the same role, because `schema.sql` runs before that account exists. |
| **Security** | No rights are gained; the boolean that meant "full control" keeps meaning it. |
| **Recovery** | None needed. Without this, nobody could do anything — including grant themselves the role that would fix it. |
| **Status** | **Verified** — `tests/api/roles-test.sh` on the upgraded database, `phase0` on a fresh one |

### The last System Administrator is demoted

| | |
|---|---|
| **Behavior** | Refused, for anyone including themselves, naming the reason. |
| **Security** | Somebody must be able to change settings and administrators, or the installation is locked out of its own configuration with no way back. |
| **Status** | **Verified** — `tests/api/roles-test.sh` |

### A session is revoked while it is in use

| | |
|---|---|
| **Behavior** | Refused on its very next request, not at the next periodic re-validation. |
| **Security** | Leaning on the framework's two-minute re-check would leave a revoked session working for up to that long, and the reason somebody revokes one is usually that they believe another person is using it. The check runs from the connection preparer, on every authenticated request, before any service method — one place, on a path every request already takes, so a new service cannot forget it. |
| **Administrator sees** | "This session was signed out.  Please sign in again." |
| **Status** | **Verified** — `tests/api/profile-test.sh` revokes one session from another and asserts the next request fails while the revoking session carries on |

### The SSH keys command cannot read the policy

| | |
|---|---|
| **Behavior** | It prints nothing, writes the reason to stderr where sshd logs it, and **exits 0**. sshd then falls through to `~/.ssh/authorized_keys` as it would on any machine. |
| **Security** | Fails closed on central keys — none are offered — while failing safe on availability. A non-zero exit would make sshd refuse the connection outright, so a fault in this command could lock people out of a machine whose local accounts are perfectly fine. |
| **Administrator sees** | "no valid cached policy; serving no central keys" in the sshd log. |
| **Status** | **Verified** — the command was run against an unjoined machine and as the unprivileged user before the directory mode was fixed |

### Central SSH access is withdrawn

| | |
|---|---|
| **Behavior** | The keys stop being sent in the policy, so the next refresh removes them and SSH is refused. The person's ordinary login is unaffected. |
| **Security** | §9.2's requirement exactly: all SSH access can be switched off without disabling the account, because SSH is its own permission rather than a consequence of LOGIN. |
| **Recovery** | Switch it back on; the keys were kept, not deleted. |
| **Status** | **Verified** — on a real machine: SSH refused after revocation, password login still succeeded |

### A policy setting removes the administrator's own way in

| | |
|---|---|
| **Behavior** | It is applied. `sshRootLogin=false` reaches every computer the policy targets and takes effect at the next refresh — including on machines being administered over root SSH, which then cannot be reached that way. |
| **Security** | The setting is doing what it was asked to do. There is no safe way for a machine to know which of its login paths its administrator is standing on. |
| **Administrator sees** | The setting's help text names the hazard before it is set: check how you reach these machines first, and set up your own account with sudo before turning root SSH off. |
| **Recovery** | The console of each machine — physical, serial, or the virtualisation host. There is no remote path back, which is the whole point of the warning. |
| **Status** | **Verified** — observed for real: applying this policy during Phase 5 testing locked the session out of the managed computer, and recovery was via the serial console. |

This is the policy engine working, not failing, and it is the strongest argument for the
`enforced` flag in the catalogue: a setting that really changes the machine deserves to be
distinguished from one that is only recorded.

---

## Server-side failures

### The database is unavailable

| | |
|---|---|
| **Behavior** | The agent API returns **503**, not 500 — this is "try again", not "your request was wrong". Agents keep serving cached policy and offline logins, including after an agent restart with the server already down. |
| **Security** | No authorization decision is made without data. |
| **Administrator sees** | `tuxdom-server status` reports the database `UNREACHABLE`, gives the command to investigate, and says that managed computers keep working. The console fails to load; Kiss logs a FATAL banner naming the database. |
| **Recovery** | `systemctl restart postgresql`. Nothing else is restarted by hand — the server and the agents recover on their own. |
| **Status** | **Verified** — `tests/vm/database-unavailable-test.sh` (16 checks) |

The 503 was not free. The connection pool hands out a connection that was opened
before PostgreSQL stopped, so the failure surfaces at query time, inside the
servlet, where the generic handler had already turned it into a 500 — the one
status that tells an agent its own request was malformed and gives it no reason
to retry. `AgentServlet.isDatabaseFailure()` walks the cause chain and answers
503 in both places a database error can appear.

### The TLS certificate file is missing or unreadable

| | |
|---|---|
| **Behavior** | Enrollment is refused — the server cannot prove its identity to a joining computer. Existing machines are unaffected. |
| **Security** | Fails closed; refuses rather than falling back to an unauthenticated join. |
| **Administrator sees** | "This server cannot verify its own TLS certificate... Set TlsCertificateFile in application.ini." |
| **Recovery** | Fix the path and restart. |
| **Status** | **Verified** — `tests/vm/server-faults-test.sh` points the setting at a file that is not there and asserts the refusal, the named setting, and that the code is never evaluated. It also asserts the server keeps *distinguishing* "I cannot verify my own certificate" from "you were served a different one" — two diagnoses that send an administrator to entirely different places. |

Note that the certificate named here is the one Tomcat actually serves, so the realistic
failure is the setting drifting away from the served file rather than the file vanishing —
remove the file and the server stops answering at all, which tests nothing about
enrollment.

### The policy signing key file is missing or malformed

| | |
|---|---|
| **Behavior** | On a fresh install a key pair is generated and stored with both halves, created 0600 and renamed into place atomically. A malformed existing file raises an error naming the file rather than silently generating a new key. |
| **Security** | Silently regenerating would invalidate every enrolled computer at once. Refusing is the safer failure. |
| **Administrator sees** | "The policy signing key file is malformed. Restore it from backup; deleting it invalidates every enrolled computer." |
| **Recovery** | Restore from backup. |
| **Status** | **Verified** — `tests/vm/server-faults-test.sh` replaces the key with half a key and asserts the server says "malformed", warns what it costs, and — the claim that matters — **does not replace the file**. Recovery restores the original key, public half unchanged, so enrolled computers still verify their policy. |

Two ways of *reaching* the malformed state were closed rather than documented. The key was
written with a plain `Files.write`, so an interruption partway through left a truncated
file — this row's own condition, arrived at by a crash or a full disk — and that write
created the file with the process umask (`rw-r--r--`) before tightening it, leaving a
window in which the key that signs every authorization decision was readable by any local
user. It is now created 0600 and renamed into place atomically, and the load path
re-applies the restriction so servers installed before the fix stop running with a
world-readable key.

### An enrollment code is guessed or replayed

| | |
|---|---|
| **Behavior** | Single-use and time-limited; both creation and use are audited; failures are audited with the reason. |
| **Security** | The certificate-binding check runs *before* the code is looked up, so a man in the middle learns nothing about whether a code was valid. |
| **Administrator sees** | `ENROLL_FAILED` events in the audit log. |
| **Status** | **Verified** — API test |

### The audit table cannot be written

| | |
|---|---|
| **Behavior** | The exception is caught and logged; the operation proceeds. |
| **Security** | Deliberate trade: an administrator who cannot disable a compromised account because the audit table is full is worse off than one with a gap in the trail. The gap is visible; a failed disable might not be. |
| **Administrator sees** | An error in the server log naming the event type that was lost. |
| **Status** | **Verified** — `tests/vm/server-faults-test.sh` renames the table away and asserts the API answers **byte-identically** to the same call a moment earlier, that the lost record is logged, and that auditing resumes on its own with nothing restarted. |

---

---

## SELinux

### The SELinux policy module fails to load

| | |
|---|---|
| **Behavior** | The package still installs, but no policy is loaded — a module that fails to resolve is rejected whole, not applied in part. Every confined login path is then denied at the agent socket while an unconfined root shell keeps working normally. |
| **Security** | Fails closed: no central login. |
| **Administrator sees** | `%post` prints the `semodule` error, names the consequence, and gives the command to retry. It no longer discards the output. |
| **Recovery** | `semodule -i /usr/share/selinux/packages/tuxdom.pp` |
| **Status** | **Verified** — SELinux suite (the grant assertion is checked to fail with the module unloaded) |

### A login domain is missing from the running policy

| | |
|---|---|
| **Behavior** | Each grant sits in its own `optional_policy` block, so a machine whose base policy lacks one type (a Cloud image has no display manager, for instance) loads everything else instead of rejecting the module. |
| **Security** | The absent domain cannot exist to log anyone in, so nothing is opened up. |
| **Administrator sees** | Nothing; this is the working case. |
| **Status** | **Verified** — SELinux suite |

### The agent runs unconfined despite the policy loading

| | |
|---|---|
| **Behavior** | The one failure here that is *not* fail-closed. With `NoNewPrivileges=yes` the kernel refuses the domain transition unless the policy permits it, so the agent keeps running as `init_t`: nothing is denied, everything works, and the confinement is absent. `init_nnp_daemon_domain` grants it. |
| **Security** | Fails **open** — which is why it is asserted rather than left to be noticed. |
| **Administrator sees** | Nothing. Only a test catches this. |
| **Status** | **Verified** — SELinux suite asserts the agent's context is `tuxdom_t` and that both transitions are present |

### A central user logs in graphically (gdm)

| | |
|---|---|
| **Behavior** | gdm runs in `xdm_t` and reads the agent's identity socket for the account, then authenticates through `gdm-password`'s PAM stack. The agent creates the home directory, which is labelled `user_home_dir_t` by the file transition rather than left `default_t`. |
| **Security** | The graphical path is confined like every other login path; the grant is to the read-only identity socket only. |
| **Administrator sees** | Nothing; this is the working case. A missing `xdm_t` grant looks like a password that is refused with no useful log line. |
| **Status** | **Verified** — `tests/vm/gdm-login-test.sh` drives the real greeter and asserts zero AVC denials |

This row was the last one asserted rather than exercised: the `xdm_t` grant was
checked against the loaded policy with `sesearch`, which is real evidence and is
not a login. It is now driven for real — keystrokes delivered through
`virsh send-key`, because a PAM conversation started from a root shell runs as
`unconfined_t` and would prove nothing about `xdm_t`.

---

## Verified by the destructive suite

`tests/integration/phase6-test.sh` drives the rows above on a real machine: server
disappears mid-session, agent killed, policy corrupted, cache corrupted, user disabled,
machine revoked. Each asserts the behaviour claimed here, so this document cannot quietly
drift away from what the software does.

Three more suites run on the VM harness (`tests/vm/README.md`):

| Suite | What it drives |
|---|---|
| `database-unavailable-test.sh` | PostgreSQL stopped under a running server, then restarted |
| `upgrade-test.sh` | A server upgraded in place over a populated database |
| `gdm-login-test.sh` | A graphical login by a central user, under SELinux enforcing |

## Covered by the operational-hazards suite

`tests/vm/operational-hazards-test.sh` drives the three events this document used to name
rather than cover. Each is an ordinary operational accident rather than an attack, and in
each the question asked last is the same one: can the person at the keyboard still log in.

### The server's certificate is rotated while computers hold the old one pinned

| | |
|---|---|
| **Behavior** | Every agent refuses the new certificate — from the client's side a replaced certificate is indistinguishable from someone standing in the middle. Identity still resolves from cached policy and offline logins still work. |
| **Security** | Fails closed on the central path; pinning is doing exactly its job. |
| **Administrator sees** | `tuxdom status` reports `REFUSED`, says the server is answering but not with the pinned certificate, and gives the re-join command. The agent logs the same thing. |
| **Recovery** | Restore the original certificate, or re-join. |
| **Status** | **Verified** |

### A client package upgrade is interrupted

| | |
|---|---|
| **Behavior** | The local administrator can still log in, the package database is intact, and reinstalling repairs the machine without a re-join — configuration lives outside the package. |
| **Status** | **Verified** |

### The disk fills up

| | |
|---|---|
| **Behavior** | The agent cannot write its cache, keeps running rather than dying on the failed write, keeps answering identity lookups from the policy it already holds, and both central and local logins keep working. |
| **Status** | **Verified** — the state directory is filled with a small mounted filesystem rather than by filling the machine's real disk, which would test journald as much as this software. |

### There is no room left on the server

| | |
|---|---|
| **Behavior** | `backup` fails rather than reporting a success it did not achieve, and leaves no half-written file wearing a `.backup` name — the thing someone reaches for on the worst day of their year. `upgrade` refuses to start, because the backup it takes first would fail. The server keeps serving throughout. |
| **Administrator sees** | `Disk space: CRITICAL`, naming the directory that is full and what to delete. |
| **Recovery** | Free space; a backup then succeeds with nothing restarted. |
| **Status** | **Verified** — `tests/vm/server-faults-test.sh` |

### An interruption lands inside a schema migration

| | |
|---|---|
| **Behavior** | A migration is one transaction. Killed mid-flight, it leaves the schema at the version it started from and none of its changes behind. Starting again applies it cleanly. |
| **Security** | No half-migrated state for an authorization decision to be read out of. |
| **Status** | **Verified** — `tests/vm/upgrade-test.sh`. The interruption is made deterministic by having another session hold an `ACCESS EXCLUSIVE` lock on the table the migration alters, so it stops *inside* `apply()` at a known point rather than the test racing a timer. |

## Not yet covered

Nothing in this document is now claimed without a test behind it.

The remaining known limitation is not a failure mode but a coverage boundary: a migration
that is interrupted **and** whose transaction the database cannot roll back — a change
outside transactional DDL — has no test, because this schema contains no such migration.
PostgreSQL makes DDL transactional, so writing one would take deliberate effort.

## Software installation policy (Phase 6)

| # | What goes wrong | What should happen | State |
|---|---|---|---|
| 35 | A policy prohibits a package another package depends on | The removal is refused, both survive, and the agent says which action to take | ✅ Verified — `git-core` prohibited; `git` and `git-core-doc` kept it installed |
| 36 | A policy prohibits openssh-server, systemd, sudo, or the agent itself | Refused when written, and refused again by the agent | ✅ Verified — 5 server-side refusals; client keeps its own list |
| 37 | A policy names software by a logical name on a mixed fleet | Each machine installs its own distribution's package | ✅ Verified — both names travel; the agent picks by package manager |
| 38 | Two policies at different levels both require software | Both are installed (union), not the more specific one only | ✅ Verified — org-wide Firefox survives a group policy adding git |
| 39 | A required package is removed by hand | It comes back without an administrator editing anything | ✅ Verified — reconcile runs on every check-in, at a 6-hour cadence |
| 40 | The agent cannot determine whether a package is installed | It does nothing and says so, rather than guessing | ✅ Verified — tri-state check; "cannot tell whether X is installed" |
| 41 | The package manager hangs on an unreachable mirror | The transaction is killed, not left running | ◑ `TimeoutStartSec=900` set and no longer silently ignored; the hang itself is untested |
| 42 | A package fails to install every time (typo, missing repository) | Logged once, retried slowly, not every check-in | ✅ 1-hour backoff, 32-entry memory |
| 43 | An interrupted package transaction | Survives an agent restart; logged under its own unit | ✅ By construction — it is a transient systemd unit, a child of PID 1 |
| 44 | A stray `tuxdom-agent --version` starts a second, unconfined agent | Unknown arguments are rejected | ✅ Fixed — `--version`/`--help` answer and exit; anything else exits 2 |

## Inventory and compliance (Phase 7)

| # | What goes wrong | What should happen | State |
|---|---|---|---|
| 45 | A disk fills up | Reported with the actual figures, not a bare flag | ✅ Verified — "1.6 GB free of 19.9 GB (8%)" after filling a real disk |
| 46 | A required package cannot be installed | Reported as missing, naming the policy that requires it | ✅ Verified with an unresolvable package name |
| 47 | The fault is repaired | The finding clears without an administrator dismissing it | ✅ Verified — disk freed and policy deleted; returned to COMPLIANT |
| 48 | An administrator saves any policy | The fleet does not all turn red until it catches up | ✅ Fixed — 15-minute grace period; found by watching recovery |
| 49 | The agent cannot read disk or CPU facts | It says so, and the compliance rule does not read "fine" | ✅ Fixed — SELinux grants added; collection failures now logged |
| 50 | A computer stops checking in | Offline, with how long it has been | ✅ Verified — "Not seen for 16 hours." |
| 51 | An older agent that knows nothing of inventory checks in | Its existing facts are kept, not blanked | ✅ By construction — each field is set only when sent |
| 52 | The agent can only answer for some required packages | No package list is sent at all, rather than a partial one | ✅ By construction — a partial list would raise false alarms |
| 53 | Inventory grows into hardware-management detail | §22's "avoid detail that does not help" holds | ✅ Test asserts serial numbers, BIOS, PCI and firmware stay absent |

## Agent upgrades (Phase 8)

| # | What goes wrong | What should happen | State |
|---|---|---|---|
| 54 | A published agent cannot serve logins | Detected and rolled back automatically | ✅ Verified on a real machine with a deliberately broken build |
| 55 | The new agent crash-loops | The verifier still runs and still rolls back | ✅ Fixed — verifier is its own systemd unit, not a child of the service |
| 56 | The upgrade replaces the process mid-flight | The self-test still happens | ✅ Fixed — marker written before the install, not after |
| 57 | A rolled-back version is offered again | Refused permanently, with an actionable message | ✅ Fixed — refusal is a file, not memory |
| 58 | The rollback runs while rpm still holds its lock | Retried until it takes | ✅ Fixed — 20 attempts, and success confirmed via `rpm -q` |
| 59 | A tampered package is served | Refused before installing | ✅ By construction — SHA-256 inside the Ed25519-signed policy |
| 60 | "Notify me first" is set | Nothing is installed | ✅ Verified |
| 61 | A rollout is staged | Computers outside the active stage are offered nothing | ✅ Verified — 0 offers at stage 0 |
| 62 | Stages are redefined | The rollout resets rather than advancing a new list to an old number | ✅ Verified |
| 63 | An agent is older than the server supports | Identified in the console *before* it stops working | ✅ Three-way classification with a sentence each |
| 64 | An audit value overflows its column | The operation still happens | ✅ Fixed — `Audit.fit()` trims and warns; found via a silent transaction rollback |

## Service accounts and API credentials (Phase 9b)

| # | What goes wrong | What should happen | State |
|---|---|---|---|
| 65 | A service account is granted a login | Impossible — it is not in the user population at all | ✅ Verified absent from the user list and from effective policy |
| 66 | An administrator loses a token | It cannot be recovered; issue another and revoke the first | ✅ Verified — token absent from every listing and the audit log |
| 67 | A credential is used outside its scope | 403, naming the missing permission | ✅ Verified |
| 68 | A credential is revoked | The next request fails | ✅ Verified — immediate |
| 69 | A service account is disabled | All its credentials stop at once | ✅ Verified, and restored on re-enable |
| 70 | A credential passes its expiry | Refused with 401, not a server error | ✅ Fixed — was a 500 from a `DATE`/`Timestamp` cast |
| 71 | A credential is created with no permissions | Refused — a secret to look after for no benefit | ✅ Verified |
| 72 | A write scope is wanted | None exists; adding one is a deliberate act | ✅ Test asserts every scope ends in `:read` |
| 73 | A new column holding a secret is added to the user table | It is not published by the API | ✅ By construction — named columns, never `select *` |

## OpenID Connect SSO (Phase 3)

| # | What goes wrong | What should happen | State |
|---|---|---|---|
| 74 | An application is registered with a wildcard redirect | Refused, with the reason | ✅ Verified |
| 75 | A code is sent to an unregistered redirect address | Refused on this server's page, never redirected | ✅ Verified — HTTP 400 |
| 76 | An authorization code is replayed | Refused; the code is deleted before validation | ✅ Verified |
| 77 | A stolen code is exchanged without the PKCE verifier | Refused | ✅ Verified — wrong verifier and missing PKCE both |
| 78 | An application presents the wrong client secret | Refused | ✅ Verified |
| 79 | An application is registered but granted to nobody | Nobody can sign in, including administrators | ✅ Verified — deny by default |
| 80 | A user is removed from a group | They lose application access immediately | ✅ Verified in sequence |
| 81 | An application is disabled | No codes are issued | ✅ Verified |
| 82 | A client library verifies the id_token | The RS256 signature checks out against the JWKS | ✅ Verified with a real crypto library |
| 83 | Access is revoked between code and token | The token is refused | ✅ Access re-checked at the token endpoint |
| 84 | The client secret is needed again | It cannot be recovered | ✅ Only a SHA-256 is stored |

## Operational polish (Phase 10)

| # | What goes wrong | What should happen | State |
|---|---|---|---|
| 85 | A fleet is healthy | The dashboard says so plainly, and emails nobody | ✅ Verified — `allClear`, and no digest is sent |
| 86 | Twelve computers go silent | One alert saying twelve, not twelve alerts | ✅ Test asserts each alert kind appears once |
| 87 | An alert can never be cleared | It should not exist | ✅ Fixed — every agent was flagged "approaching unsupported" |
| 88 | An administrator simulates a policy | Nothing changes | ✅ Verified — effective policy unchanged afterwards |
| 89 | A value is not what was expected | The chain is shown, and matches the value | ✅ Verified — explanation compared against effective policy |
| 90 | A service method changes state without a role check | Caught before release | ✅ `tests/unit/authorization-test.sh`, run every regression |
| 91 | An Auditor tries to strip an administrator's MFA | Refused | ✅ Fixed — `Mfa.resetForUser` now requires RESET_AUTH |
| 92 | The server cannot sign policies | Diagnostics say so, by trying | ✅ Signs a real policy as the check |
| 93 | The database is a migration behind | Diagnostics refuse to call it healthy | ✅ Compares schema against the code's expectation |
| 94 | No mail relay is configured | Said plainly, not reported as an error | ✅ "not configured; alerts appear on the dashboard only" |

## Security hardening (post-review)

| # | What goes wrong | What should happen | State |
|---|---|---|---|
| 95 | Somebody guesses administrator passwords | Guessing is bounded and escalates | ✅ Fixed — was 12/second; now ~6 checked per 30s |
| 96 | An attacker guesses badly on purpose to lock out a real administrator | The real administrator is unaffected | ✅ Verified — key is (address, username) |
| 97 | Someone reads the database | No authorization code or access token is usable | ✅ Fixed — SHA-256 at rest; verified zero raw matches |
| 98 | An unexchanged authorization code is left behind | It is deleted, not merely ignored | ✅ Fixed — swept once a minute |
| 99 | An administrator leaves and their account is disabled | Their session stops working at once | ✅ Fixed — was: it kept full rights until restart |
| 100 | An account is deleted | Its sessions stop working | ✅ Fixed |
| 101 | An application's client secret is guessed | Refused with HTTP 429 | ✅ Verified |
| 102 | An API bearer token is guessed | Refused with HTTP 429 | ✅ Verified |
| 103 | The SSO login form is used for password guessing | Bounded, same as the console | ✅ Verified |


## VM suite re-run after Version 2

Every VM suite was re-run after the Version 2 work and the security hardening, on
real machines, because the agent, the SELinux module, the session guard and the
login path had all changed since they last ran.

| Suite | Result | What it proves is still true |
|---|---|---|
| gdm-login | 13/13 | A central user logs in at a real gdm greeter under SELinux enforcing, with **zero** denials of any kind |
| server-faults | 27/27 | Malformed signing key, unwritable audit table and a full backup disk are each reported rather than papered over |
| operational-hazards | 22/22 | Certificate rotation, an interrupted client upgrade and a full client disk all leave logins working |
| database-unavailable | 16/16 | Managed computers keep resolving and logging in with the database down, and recover with nothing restarted |
| upgrade | 28/28 | A server upgrade killed inside a migration rolls back whole; the schema is never left in between |
| join-rollback | 14/14 | A join that fails partway undoes everything it changed, and a retry then succeeds |

| # | What goes wrong | What should happen | State |
|---|---|---|---|
| 104 | A test asserts ambient demo data it did not create | It tests the property instead, and cannot rot | ✅ Fixed — the offline group check now compares against the online list |


## Two silent bugs (post-V2)

Neither produced an error, a log line, or a failed request. Both were found by
reasoning about the mechanism, and both are now covered by
`tests/vm/latent-bugs-test.sh`, which **reproduces** each rather than inspecting
the fix.

| # | What goes wrong | What should happen | State |
|---|---|---|---|
| 105 | Two migrations are given the same number | The server refuses to start, naming the number | ✅ Fixed — caught before it can touch a database |
| 106 | A migration number is reused across releases | Reported by number, never skipped in silence | ✅ Fixed — per-migration ledger, not a high-water mark |
| 107 | A database predates the ledger | Its history is inferred once, then recorded | ✅ Backfilled from the high-water mark, descriptions adopted |
| 108 | A server upgrade changes what a policy contains | Every agent refetches exactly once | ✅ Fixed — policy version raised when the building code changes |
| 109 | A server is restarted without changing anything | No fleet-wide refetch | ✅ Verified — the version does not move |
| 110 | The upgrade suite finishes | The server is left able to migrate again | ✅ Fixed — it left `schema_version` at 900 forever |
| 111 | A test restores a source file with `mv` | The next build actually rebuilds it | ✅ Fixed — timestamps preserved by `mv` left a stale class |


## The Debian path (never previously executed)

A complete Debian branch had been written for software policy, inventory, and
agent upgrades — `apt-get`, `dpkg`, `dpkg-query`, per-distribution package
names — and **not one line of it had ever run**. Every test until now was on
Fedora. Six defects, five of them in the feature that can stop a machine
serving logins.

| # | What goes wrong | What should happen | State |
|---|---|---|---|
| 112 | The agent looks for itself at a fixed path | It asks the kernel where it is | ✅ Fixed — Debian installs to `/usr/sbin`, the code assumed `/usr/bin`, so the post-upgrade verifier could never start |
| 113 | An agent upgrade runs `rpm` on Debian | It uses the machine's own package manager | ✅ Fixed — install, rollback and version query were all rpm-only |
| 114 | The agent waits for its own replacement | It does not wait; it cannot | ✅ Fixed — installing the agent stops the agent, killing the waiter mid-transaction |
| 115 | The install request races the agent's shutdown | The install is owned by PID 1 before the agent can die | ✅ Fixed — scheduled as a transient timer, so the race cannot happen |
| 116 | A failed install is reported as success | The version actually installed is checked | ✅ Fixed — "the agent answers" was the old agent answering |
| 117 | An upgrade leaves the agent stopped | A joined machine gets its agent back | ✅ Fixed — the package deliberately never starts on install (right), which also meant never restarting on upgrade (wrong) |
| 118 | Security updates on Debian | Counted, or reported as unknown | ✅ Fixed — only `dnf` was ever asked, so every Debian machine reported "0 waiting" |

Verified on Debian 13: required software installed via `apt-get`, prohibited
software removed via `dpkg --remove`, a removal with dependents **refused** with
both packages intact, full inventory collected, and a self-upgrade that
scheduled, installed, verified itself and came back serving. Fedora re-checked
afterwards and unaffected.
