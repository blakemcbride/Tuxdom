# Tuxdom — Application Details

A simple centralized identity, access, and computer administration system for Linux
desktops and servers. The product plan is `../tuxdom-plan.md`
(Version 1) and `...-v2-plan.md` (Version 2). The engineering plan is
`../IMPLEMENTATION-PLAN.md` — read it before changing the architecture.

`AI/KnowledgeBase.md` is the generic Kiss framework reference and must stay identical to
canonical Kiss. Everything application-specific belongs in this file.

## Repository layout

```
LinuxNetworkAdmin/
  admin/      the Kiss application (server + web console)   <- this tree
  client/     the all-C agent, PAM module, NSS module, CLI
  tests/      api/ (protocol + console), unit/ (NSS, base64), integration/ (containerized),
              vm/ (real VMs: SELinux enforcing, and the Debian PAM mechanism),
              acceptance/ (Phase 7: the 19-step demonstration on four clean VMs),
              fuzz/ (the NSS module, sanitized -- risk #1's named mitigation)
  packaging/  rpm/ and deb/ (client packages), server-rpm/ + server/ (server package)
  docs/       threat model, failure matrix, man page
```

`./bld` runs from `admin/`, not the repo root. The C client has its own Makefile and is
not built by `bld`.

## Locked-in architecture decisions

- **Server**: Kiss framework, Java 21, PostgreSQL 18 (database and role both `tuxdom`).
- **Client**: all C — agent daemon, `pam_tuxdom.so`, `libnss_tuxdom.so.2`,
  and the `tuxdom` command.
- **Targets**: Fedora 44 (RPM), Debian 13 and Ubuntu 26.04 LTS (.deb), client *and*
  server on both. Same C; different PAM mechanism, multiarch paths, PostgreSQL cluster
  management, and mandatory access control (SELinux vs AppArmor).
- **POSIX id base**: 1879048192 for uids, 1889048192 for gids, both from systemd's
  documented unused range above the container block. Decided at install and **immutable**
  — `PosixIds` never reuses an id, because reuse would let a new person inherit a deleted
  user's files on every managed computer.
- **Ed25519** comes from the JDK's own provider (Java 15+). Bouncy Castle is in
  `Tasks.java` for **Argon2id only** — that is the sole dependency added to the framework
  build.

## The two APIs

The console and the agents do not share a transport, and that is deliberate.

- **Console** — Kiss JSON-RPC at `/rest`, UUID session in the in-memory `UserCache`.
  Right for a browser.
- **Agents** — `com.tuxdom.api.AgentServlet`, a self-registering
  `@WebServlet("/api/v1/*")`. Its own authentication, its own error shape, explicit version
  in the path. Kiss's session model is per-human, does not survive a restart, and has no
  request signing, so it is the wrong fit for a machine. Nothing needs
  `allowWithoutAuthentication` for agents — they never enter the Kiss session layer.

Machine requests carry `X-SD-Machine`, `X-SD-Timestamp`, `X-SD-Nonce`, `X-SD-Signature`,
an Ed25519 signature over
`METHOD \n PATH \n TIMESTAMP \n NONCE \n SHA256(body in hex)`. ±60 s clock skew,
in-memory nonce cache for replay.

## Enrollment binds to the actual TLS certificate

The enrollment code doubles as the key for an HMAC covering the SHA-256 of the certificate
the client was served. **The server must independently know its own certificate**
(`TlsCertificateFile` in `application.ini`) and compare — trusting the client-reported
digest would make the binding prove nothing, since a man in the middle would simply report
its own. `AllowInsecureEnrollment = true` bypasses this for development **only**.

## Policy is a signed snapshot, not a lookup API

`PolicyBuilder.buildSigned()` returns
`{"policy": "<base64 of the signed bytes>", "signature": "<base64>"}`. The exact
transmitted bytes are what is signed, so neither side re-serializes and no canonical JSON
ordering is needed — and the agent verifies **before** parsing, which is the right order
for untrusted input.

The snapshot contains every user and group authorized on that computer, so NSS never makes
a network call and offline behavior is correct by construction. This is right for hundreds
to low thousands of users and would need a delta protocol beyond that.

**Any change that could alter what an agent should see must call
`Settings.bumpPolicyVersion()`.** `Directory` does this for every mutation; that is why
user and group changes go through it rather than being written inline in services.

## Sudo is group membership, never a generated file

The client package ships a static `/etc/sudoers.d/50-tuxdom` referencing the
synthetic group `tuxdom-sudo`, whose membership arrives in the policy snapshot.
Nothing on the managed computer is rewritten when sudo policy changes, there is no
`visudo` validation in the hot path, and it fails closed — if the agent is down the group
is empty and no central user gets sudo.

## Client rules that are not negotiable

- **`libnss_tuxdom.so.2` links libc and nothing else.** It is `dlopen`'d into every
  process that resolves a user, including setuid ones. The Makefile's `link-check` target
  fails the build if any other `NEEDED` entry appears. This is why the agent IPC protocol
  is hand-rolled binary rather than JSON — a JSON parser in that position is a dependency
  the module cannot afford.
- **Two sockets.** `/run/tuxdom/nss.sock` is 0666 and answers only identity
  lookups; `/run/tuxdom/pam.sock` is 0600 and is the only path carrying a password
  or an access decision. The daemon also refuses auth opcodes on the unprivileged socket,
  so a future mode change cannot silently expose it.
- **`files` first in `nsswitch.conf`, `pam_unix` first in every PAM stack.** Local
  accounts never depend on this software to log in.
- **Never hand-edit `/etc/pam.d`.** Both distributions generate it, by different means, and
  `client/pam-wiring/` has one script per mechanism plus `tuxdom-pam-wire`, which dispatches on
  whichever tool is actually present rather than on `/etc/os-release`:
  - **Fedora** — `authselect` custom profile, based on whatever profile was already
    selected so an existing SSSD setup is preserved. `nsswitch.conf` is generated too.
  - **Debian** — a `pam-auth-update` profile in `/usr/share/pam-configs/`, at priority
    **128** against `pam_unix`'s 256 (pam-auth-update orders Primary modules by *descending*
    priority, so anything below 256 lands after `pam_unix` — which is the ordering the
    entire lockout story depends on). Account is **Additional**, not Primary: as Primary our
    module would be chained into `pam_unix`'s own success/deny jumps and a machine whose
    agent is down would have that chain decide the fate of local accounts too.
    `nsswitch.conf` is *not* generated on Debian, so the script edits it and keeps its own
    backup, which `leave` restores byte-for-byte.
- **The `group:` line needs `[SUCCESS=merge]` before our source** on both. Without it glibc
  stops at the first source that answers, so a central user in a local group gets one
  membership list instead of the union — which breaks the sudo grant in a way that looks
  like a policy bug.
- **`join` refuses to run** unless a local account with a real shell belongs to the
  administrative group. Which group that is gets *detected* (`wheel` on Fedora, `sudo` on
  Debian) rather than assumed — hardcoding `wheel` made `join` refuse on every Debian
  machine. That account is the machine's recovery path.

## The server package

`packaging/server-rpm/` builds an RPM; `packaging/server-files/` holds what it installs.
Deliberate choices worth not re-litigating:

- **Tomcat is bundled** (`bin/`, `lib/`, `conf/` only). Kiss needs Servlet 6.1, which is
  Tomcat 11; Fedora 44 ships Tomcat 10.1, so this is not a preference. Tomcat's own
  webapps — docs, examples, manager — are left out.
- **CATALINA_HOME is package-owned and read-only** (`/usr/share/tuxdom-server/tomcat`),
  **CATALINA_BASE is instance state** (`/var/lib/tuxdom-server/tomcat`), with `conf`
  symlinked to `/etc/tuxdom/tomcat` and `logs` to `/var/log/tuxdom-server`.
  An upgrade replaces the whole of CATALINA_HOME and touches nothing else.
- **`%post` deletes any exploded `webapps/ROOT` before copying the new WAR.** Tomcat will
  not re-expand a WAR over an existing directory, so without this an upgrade silently keeps
  running the old code.
- **The package configures nothing.** `tuxdom-server setup` creates the database
  role and database, initializes the PostgreSQL cluster if it has never been, adds two
  `pg_hba.conf` lines scoped to this one role and database on loopback, applies the schema
  only to an empty database, generates a self-signed certificate, writes
  `/etc/tuxdom/server.ini`, and starts the service. Roughly three seconds.
- **Config lives outside the WAR.** `KissInit` reads `/etc/tuxdom/server.ini` when
  it exists (override with `TUXDOM_CONFIG`) and falls back to the in-tree
  `application.ini`, so the development tree is unaffected. Inside the WAR an upgrade would
  overwrite the credentials.
- **The certificate is self-signed on purpose.** Enrollment authenticates it with an HMAC
  keyed by the enrollment code, so a CA proves nothing extra. Its SANs must include every
  name *and IP address* the server may be reached by: enrollment does not check the
  hostname, but the pinned connection afterwards uses `VERIFYHOST=2`, so a certificate
  naming only the FQDN lets a computer enrol by IP and then fail every check-in.
- **The signing key is generated at startup**, not on first use, so a backup taken before
  the first computer enrols still contains it.

## Scheduled backups

A systemd timer (`tuxdom-server-backup.timer`), not the application's cron.
A backup that only runs while the application is healthy is exactly backwards: the
times you most want last night's backup are the times the application was not
healthy. The timer also runs as root, which reading the signing key (0600 root) and
writing `/var/backups/tuxdom` (0700 root) both require — and the server
account deliberately can do neither.

`Persistent=true` so a machine that was off overnight backs up when it returns;
`RandomizedDelaySec=1h` so servers installed from one image do not all dump their
databases at the same instant. `setup` enables it; installing the package does not.

The package owns `/var/backups/tuxdom`. Under `ProtectSystem=strict` a
`ReadWritePaths` that does not exist makes the unit fail to start *before* it can
create the directory — so on a fresh server the first scheduled backup failed with
`226/NAMESPACE` until the package owned the directory.

## Development setup

```
createdb/role: tuxdom / tuxdom      (password in application.ini, gitignored)
psql -U tuxdom -d tuxdom -f admin/schema.sql
cd admin && ./bld build && ./bld start-backend  # console on :8001, frontend dev :8000
cd client && make                               # runs link-check automatically
```

First start writes `admin/src/main/backend/first-admin-password.txt` (0600) with a
generated password. It is written to a **file**, not just logged: the root log level
defaults to `error`, so a `logger.warn` would be silently discarded, and this is the only
copy of that credential.

Tests: `tests/api/agent-api-test.sh` (24 checks, independent openssl/curl implementation of
the wire protocol — deliberately not written against the agent, so agent and server cannot
be wrong in the same way and still pass) and `tests/unit/nss-harness.c` (`dlopen`s the NSS
module directly, including the ERANGE path, without installing it).

## Console screens

`Dashboard`, `Users`, `Groups`, `Computers`, `Audit` under `src/main/frontend/screens/`,
with `Framework` as the navigation shell. The application theme is
`src/main/frontend/tuxdom-theme.css`, loaded from `index.js` via bootstrap's own
`addStylesheet` — **not** by editing `kiss/bootstrap.js`, which is framework territory.
It sets Kiss's `--kiss-ui-*` tokens rather than overriding component internals.

Four Kiss details that are easy to get wrong and were, once each:

- **`application.ini` has no inline comments.** `IniFile.parse` treats a line as a comment
  only when it *starts* with `#`, so `Password = "secret"   # generated` makes the comment
  part of the password. The failure is a server that starts, deploys, and reports it
  cannot reach a database that is running and correctly configured. This is generic Kiss
  behaviour and belongs in `AI/KnowledgeBase.md`, which already documents the neighbouring
  trap that a bare `Key =` parses to null and throws — upstream it there when convenient.

- `grid.setOnSelectionChanged(fn)` passes an **array** of selected rows, not a row.
- `grid.setOnRowDoubleClicked(fn)` passes **nothing**; read `grid.getSelectedRow()`.
- A checkbox built in JS needs `defaultChecked` set as well as `checked`. The save paths
  diff `checked !== defaultChecked`; without it, *removing* a membership reads as "no
  change" and is silently discarded.

Also: PostgreSQL `count(*)` is `bigint`, so `Record.getInt` rejects it — use `getLong`.

## Packaging

`packaging/client-rpm/build-client-rpm.sh` builds the client RPM into `packaging/client-rpm/out/`. It stages
only `client/` and `docs/` into the tarball — never the whole tree, because
`admin/src/main/backend/application.ini` holds a database password.

Two portability traps the package hit:

- **Fedora 42 merged `/usr/sbin` into `/usr/bin`**, so `%{_sbindir}` == `%{_bindir}`. The
  Makefile no longer derives `sbin` from `PREFIX`; the spec passes `SBINDIR`/`BINDIR`
  explicitly, and the systemd unit's `ExecStart` is substituted at install time rather
  than hardcoded — it would otherwise be wrong on Fedora or on Debian, whichever way it
  was written.
- **Installing must never change authentication.** The scriptlets touch nothing in
  `/etc/pam.d` or `/etc/nsswitch.conf`; only `join` does that. `%preun` runs `leave` so a
  package removal cannot strand a machine wired to a module that is disappearing.

## Integration test images

`tests/integration/Containerfile.fedora-systemd` builds `sd-fedora-systemd:44`, a Fedora
image that boots systemd as PID 1 so the agent starts the way it will in production.
Build it once with `--network=host` (the default build network has no DNS here).

It **masks `systemd-resolved`**: with `--network=host` the container shares the host's
network namespace, so a resolved started inside claims the `127.0.0.53` stub without
upstream configuration and breaks DNS for everything, including `dnf`. The harness writes
a working `resolv.conf` from the host's upstream server after start.

Also note `--network=host` shares the **UTS** namespace, so the container reports the
host's hostname. Tests must identify a machine by its `machineId`, not its hostname —
matching on hostname picks up stale records from earlier runs and reports product
failures that did not happen.

## Access rules

`com.tuxdom.policy.AccessRules` is the only place that decides who may do what
where. Four rules govern it, and each exists for a reason:

- **Default deny.** No rule granting login means no login. An administrator who writes one
  rule expects a grant, not an addition to an implicit "everyone, everywhere".
- **Explicit DENY beats any LOGIN.** That is how an exception is carved out of a broad
  grant. If a grant could override a denial, the exception could not be expressed and
  rule creation order would start to matter.
- **SUDO is evaluated independently of LOGIN**, so granting one can never quietly grant
  the other.
- **A disabled rule is ignored entirely**, including a disabled DENY.

Because access is default-deny, both `schema.sql` and `Migration004AccessRules` seed one
visible, deletable rule — *everyone may log in to all computers*. Without it, upgrading an
existing installation would lock every person out of every machine the moment the server
restarted. It is an ordinary row on the Access screen, not special-casing in the
evaluator, so an administrator tightening access can see exactly what they are removing.

**Enforcement happens on the live login path, not only in the policy snapshot.**
`/api/v1/authenticate` and `/api/v1/authorize` both consult `AccessRules`. The snapshot is
filtered too, but an agent only refetches it at its next check-in (default 300s), so
relying on the snapshot alone would leave a revoked person able to sign in for minutes
after the rule changed. NSS lookups *do* come from the snapshot, by design — so `getent`
reflects a rule change only after a check-in, while login reflects it immediately.

## Central sudo

Sudo rights are delivered as **membership of a synthetic group**, never by rewriting a
file on the managed computer. The package installs one static line:

```
%tuxdom-sudo ALL=(ALL:ALL) ALL
```

`tuxdom-sudo` exists only in the policy snapshot — it is never a row in the
database. Its gid is drawn from the slot immediately below the group base so it can never
collide with an allocated gid, and its membership is whoever a SUDO rule currently covers.
Granting sudo therefore changes nothing on disk anywhere.

Three properties fall out of that, and all three are covered by `phase5-test.sh`:

- **Nothing is rewritten.** The test hashes `/etc/sudoers.d/50-tuxdom` before and
  after a grant and requires it byte-identical.
- **It fails closed.** With the agent stopped the group cannot resolve, so it is empty and
  no central user has sudo — while local `wheel` members are untouched. That is the whole
  reason for using a group rather than editing sudoers.
- **Sudo is independent of login.** A SUDO rule grants sudo and says nothing about signing
  in; a LOGIN rule says nothing about sudo. `AccessRules` evaluates them separately.

Granting and revoking use their own audit event types (`SUDO_GRANTED`, `SUDO_REVOKED`)
rather than the generic rule events. Filtering by event type is how the audit log is
actually read, and "who changed sudo rights" must not require reading every rule change to
answer.

## Status

**Phases 0 through 7 are complete, and so are PLAN2's phases A through F.** Verified on
Fedora 44:

| Suite | Result | What it proves |
|---|---|---|
| `tests/api/agent-api-test.sh` | 29/29 | Agent wire protocol, independently implemented in openssl/curl |
| `tests/api/console-test.sh` | 45/45 | Every service call the console screens make, in screen order |
| `tests/integration/phase0-test.sh` | 33/33 | Real join, PAM/NSS wiring, login, home dir, leave, lockout canary |
| `tests/integration/phase2-test.sh` | 49/49 | dnf install, one-command join, appears in console, remove, re-join |
| `tests/integration/phase3-test.sh` | 31/31 | Two machines: per-computer authorization, DENY precedence |
| `tests/integration/phase4-test.sh` | 26/26 | Offline login, expiry, purge on reconnect, encrypted cache |
| `tests/integration/phase5-test.sh` | 32/32 | Central sudo through sudo(8) itself, fail-closed, static sudoers |
| `tests/unit/b64-test.c` | 10/10 | The base64 overflow, with buffer canaries |
| `tests/unit/cache-test.c` | 47/47 | Cache expiry, tamper detection, encryption at rest, the cached-credentials report, a corrupted entry |
| `tests/unit/nss-harness.c` | all pass | NSS module via dlopen, including ERANGE |
| `tests/unit/nss-initgroups-test.c` | 4/4 | `initgroups_dyn` honours `limit` and `*size` |
| `tests/fuzz/nss-fuzz.c` | 320M execs clean | NSS buffer packing and ERANGE, ASan+UBSan |

**240 checks.** Phase 5 passed on its first run — the Phase 3 groundwork (independent SUDO
evaluation, synthetic group population) was correct, so nothing in the client needed
changing.

On real virtual machines, which is the only place the rest of it can be seen — containers
run unconfined, so a policy module can be wholly broken with every container check passing:

| Suite | Result | What it proves |
|---|---|---|
| `tests/vm/guest-login-test.py` | 21 / 9 / 9 | Eight login vectors: Fedora (SELinux enforcing), Debian 13, Ubuntu 26.04 |
| `tests/vm/console-login-test.py` | pass | The serial console path, `local_login_t`, driven from the host |
| `tests/vm/gdm-login-test.sh` | 13/13 | A graphical login by a central user, zero AVC denials |
| `tests/vm/database-unavailable-test.sh` | 16/16 | PostgreSQL stopped under a running server, and the recovery |
| `tests/vm/upgrade-test.sh` | 28/28 | In-place upgrade, an interrupted one, and an interruption inside a migration |
| `tests/vm/server-faults-test.sh` | 27/27 | Missing certificate, malformed signing key, unwritable audit table, no disk |
| `tests/vm/join-rollback-test.sh` | 14/14 | `join` failing at its riskiest step leaves nothing behind |
| `tests/vm/operational-hazards-test.sh` | 22/22 | Certificate rotation, interrupted client upgrade, full disk |
| `tests/acceptance/phase7-demo.sh` | 49/49 | The documented first-hour walkthrough, on four freshly built machines |

Every one of these was run **twice in a row** before being believed. Three of them only
passed the first time when they were written — see item 25.

**All 23 rows of `docs/failure-matrix.md` are Verified.**

### Bugs the tests caught, worth not reintroducing

1. **One-byte heap overflow in `tux_b64_decode`.** `EVP_DecodeBlock` always writes whole
   3-byte groups; decode through scratch space, never into an exact-sized caller buffer.
2. **`account required pam_unix.so` calls `getspnam()`** and returns `PAM_AUTHINFO_UNAVAIL`
   with no shadow entry, denying every central user. Serve shadow entries with `*`.
3. **`pam_localuser` must precede our account module**, or a stopped agent breaks sudo and
   login for *local* accounts too — a lockout.
4. **A one-time secret must not ride a configurable log level.**
5. **`enrollment_code.used_by_computer` had no `ON DELETE` action**, so removing any
   computer failed. Migration 003.
6. **Authorization was not enforced on the login path.** The snapshot filtered users
   correctly but `/api/v1/authenticate` checked only the password. Found only because the
   Phase 3 test drives the real PAM stack rather than reading the policy document.
7. **Removing a computer left dangling `access_rule_target` rows** — the column is
   polymorphic so it cannot carry a foreign key. Harmless (ids are never reused) but it
   accumulated rules reading "may log in to a removed computer". `Computers.remove()`
   clears them and audits any rule left with no targets.
8. **PostgreSQL `count(*)` is `bigint`** — use `Record.getLong`.
9. **The SELinux module never loaded, and nothing said so.** Five separate defects, all
   invisible to the container suite because containers run unconfined. In the order they
   had to be peeled apart: `sudo_t` does not exist in Fedora's policy (sudo domains come
   from a per-role template under the `sudodomain` attribute), so the module failed to
   resolve and was rejected **whole**; `%post` discarded the error with `2>/dev/null || :`;
   the file context named `/usr/sbin/tuxdom-agent`, which Fedora 42's usr-merge
   turned into a path that never matches; `NoNewPrivileges=yes` blocked the domain
   transition, so the correctly-labelled binary still ran as `init_t`; and no file
   transition existed for home directories, so a central user's first login created none.
   Each of the first, third and fourth alone made the entire module a no-op. The fourth is
   the dangerous one — it fails **open**, with nothing denied and nothing to notice.
   See `tests/vm/`.
10. **`join` would have refused on every Debian machine.** The emergency-administrator
    check looked for the `wheel` group, which Debian does not have — it uses `sudo`. The
    check is now on which group *exists*, not on which distribution this is. The same
    hardcoding appeared twice more in operator-facing text: the "create one first" message
    named `useradd -G wheel`, and the leave-failure message told the reader to run
    `authselect select local --force` on a machine with no authselect. Wrong instructions
    in a recovery message are worse than none — that is the one place a person is already
    stuck.

11. **`initgroups_dyn` did not honour `limit`.** The check sat inside the "caller's array
    is full" branch, where both paths broke anyway, so it was dead code: a caller asking for
    at most two groups and passing an array of eight got up to eight. Not memory corruption
    (the module never wrote past `*size`) and not reachable through glibc, which passes `-1`
    or `NGROUPS_MAX` while replies cap at `TUX_MAX_GROUPS` — but the module ABI is shared
    with every libc, and the dead `break` is proof the enforcement was intended and lost.
    Found by `tests/fuzz/`, the mitigation the plan named for its own top-ranked risk and
    the last one to be built. Three harness defects came first, each reporting millions of
    clean executions while testing nothing — the wire format is little-endian and the
    generator wrote big-endian, the limit flag shared a byte with the entry-point selector
    (`(rnd() % 7) | 0x80` is a different function), and reply shapes were paired with
    entry points at random. See `tests/fuzz/README.md`.

12. **The Phase 7 login checks were not testing passwords.** `login-probe.py` ran
    `su - mary` as root, and `/etc/pam.d/su` begins with
    `auth sufficient pam_rootok.so` — so the authentication stack was skipped entirely
    and any password succeeded, including none. The checks proved the name resolved and
    the account/session stacks allowed it, which is *most* of what they claimed but not
    the part with "password" in it. The probe now authenticates from an unprivileged
    account (`runuser -u opsadmin -- su - mary`), the same fix applies to the VM suite's
    `su` vector, and both suites now also assert that a **wrong** password is refused —
    the check that would have caught this on day one. Phase 7 re-runs 49/49.

13. **`%post` replaced the WAR underneath a running Tomcat.** An upgrade produced two
    failures at once: the running instance lost the files it was serving from, and the
    instance that started next could read a 60 MB WAR that was still being written
    (`zip END header not found`). Worse, a deploy that failed halfway left a partial
    `webapps/ROOT/`, and Tomcat prefers a directory to a WAR of the same name — so every
    later start silently served that empty directory, 404 on everything, while the log
    said "startup in 70 milliseconds" and systemd reported active. `%post` now stops the
    service, removes both `ROOT` and `ROOT.war`, copies, and starts again only if it was
    running. Found by `tuxdom-server upgrade`, on its first real run.

14. **Kiss's `JSONObject` has no `opt*` accessors, and its `JSONObject(Object)` constructor
    will happily take a String.** Code written from muscle memory (`optString`, `optLong`,
    `optBoolean`) compiles under Groovy and throws at runtime, and the `catch` around it
    reported "never backed up" for a server backed up minutes earlier — a wrong answer that
    looks like a right one, which is the worst thing a status panel can do. Use
    `getString(key, dflt)` / `getLong(key, dflt)` / `getBoolean(key, dflt)`, and do not let
    a `catch` swallow the reason. Generic Kiss behaviour; belongs in `AI/KnowledgeBase.md`
    alongside the other `IniFile`/JSON traps when convenient.

15. **Ubuntu confines `unix_chkpwd`; Debian does not.** It is the setuid helper `pam_unix`
    uses to check a password, and it resolves the account first — loading our NSS module,
    which connects to `/run/tuxdom/nss.sock`. Under Ubuntu's profile that connect is
    denied, the module returns UNAVAIL, and **every** authentication path fails at once
    (ssh, su, sudo, cron, logind — six of eight vectors). Nothing in the logs mentions this
    software; the symptom is "Authentication failure" for a user who plainly exists. Fixed
    by shipping `/etc/apparmor.d/local/unix-chkpwd`, the extension point the distribution
    profile ends by including — the direct counterpart of `client/selinux/tuxdom.te`.
    Both the normal and `attach_disconnected` path forms are required. Debian trixie
    enforces 7 profiles and none touch login; Ubuntu 26.04 enforces 101. "Debian and Ubuntu
    are the same" is the assumption this cost.

16. **A pooled connection makes a stopped database look like a bad request.** With
    PostgreSQL stopped, the agent API answered **500**, not the 503 the failure matrix
    promises. The pool hands out a connection opened before the database went away, so
    `getConnection()` succeeds and the failure surfaces at query time, inside the servlet,
    where the generic handler had already classified it. 500 tells an agent its own request
    was malformed and gives it no reason to retry — precisely the wrong instruction to a
    fleet that should be backing off and serving cached policy.
    `AgentServlet.isDatabaseFailure()` walks the cause chain and answers 503 at both points
    a database error can appear. Found by `tests/vm/database-unavailable-test.sh`, which
    also showed that probing this needs the agent's own check-in: every unauthenticated
    shortcut is rejected before the database is touched, so `curl` cannot reach the code
    under test.

17. **The gdm greeter's user list is not a stable target, and the documented way to turn
    it off does not work.** Driving a real graphical login means sending keystrokes from
    outside the guest, and blind keystrokes need a known screen. Three sources disagree
    about what the greeter draws — `/etc/passwd` two accounts, AccountsService two, the
    greeter one, because it hides the passwordless cloud-init account. The list also
    *grows*: AccountsService caches a central user after her first login, so `mary`
    appeared on the greeter by her full name (read from the GECOS field our NSS module
    serves) and navigation that worked once selected the local admin the next time, typing
    her password into a different account. And `disable-user-list` in `/etc/gdm/custom.conf`
    — the answer everywhere — has no effect on current GNOME; the setting gdm reads is
    `org.gnome.login-screen disable-user-list` in its dconf database. Writing the ini key
    and grepping the file back produced a confident PASS while the greeter went on drawing
    the list, which is the same shape of mistake as item 14: a check that confirms what was
    written rather than what took effect.

18. **A journal search with no lower bound will confirm a login that never happened.** The
    first version of the gdm test asserted "gdm's PAM stack opened the session" by grepping
    the whole journal. It reported PASS while every other check in the same section failed,
    because it matched a successful login from an hour earlier. Anything asserted against
    an append-only log has to be scoped to the run — the audit-log offset pattern already
    used for AVC denials, and `--since` for the journal.

19. **`tux_cache_has_entries()` answered a different question from the one asked.** It was
    `stat(cache) && st_size > 0`, and an encrypted file is never zero bytes — it carries a
    12-byte nonce and a 16-byte tag whatever the plaintext is. So a cache holding **no**
    entries still reported that it held credentials, and so did one that no longer decrypts
    at all. The agent sends this at every check-in and the console renders it as a sentence
    about a machine that may have been stolen: *"Yes — users who signed in here can still
    sign in offline."* The wrong case is the one that matters most: emptying the cache is
    exactly what purging the last centrally disabled user does, so the administrator who
    had just disabled someone was told the disable had not taken hold. It now decrypts and
    looks for an entry the verifier could actually accept. `tests/unit/cache-test.c` covers
    the empty, the populated, the emptied and the undecryptable cases.

20. **The policy signing key was created world-readable, then chmod'd.** `Files.write`
    creates with the process umask — demonstrably `rw-r--r--` — and `restrictToOwner` ran
    afterwards, leaving a window in which the key that signs every authorization decision
    for every managed computer was readable by any local user. The comment above it said
    "The file is created 0600", which was the intent and not the behaviour. It is now
    created 0600 by `Files.createTempFile` with the permissions as a creation attribute.
    The load path also re-applies the restriction, because servers installed before this
    are already running with a world-readable key and will never rewrite the file.

21. **And it was written non-atomically.** A plain `Files.write` over the target means an
    interruption — a crash, a full disk — leaves a truncated key file, which the loader
    correctly rejects as malformed. `docs/failure-matrix.md` calls that state recoverable
    only from backup, so an ordinary interruption could reach the one condition the
    document treats as most serious. The content now goes to a temporary file in the same
    directory and is renamed over the target. The C client had done this for its config
    since Phase 0 (`tux_config_save`); the server's most critical secret had not.

22. **`snprintf` returns what it *would* have written.** Both cache rewrite loops did
    `used += snprintf(buf + used, cap - used, ...)`, so a truncated write pushes `used`
    past `cap`, after which `cap - used` underflows to a huge `size_t` and the next call
    writes past the end of the heap buffer. `cap` is sized so this cannot currently happen,
    which is precisely why it would go unnoticed if that ever stopped being true — and the
    plaintext is authenticated, so it is not attacker-reachable today. Both sites now check
    the return. The same trap in `copy_skel` was live rather than latent: a long enough name
    in `/etc/skel` silently created a **differently named** file in someone's home
    directory. Both were sitting behind `-Wformat-truncation` warnings the build printed
    on every run.

23. **A file deleted from the sources was still shipped in the package.** `copyTree` is
    additive and mtime-incremental — right for a copy, wrong for a deployment. Nothing ever
    removed a file from `work/exploded`, and `war()` jars that directory, so deletions never
    reached the WAR. This was carried as "deployment hygiene: a deleted screen keeps being
    served until `./bld clean`", which understated it in the one way that mattered: the
    staging directory is what ships. The built RPM contained six services deleted from
    source — Kiss's sample `Crud.groovy`, `MyGroovyService`, `MyJavaService`,
    `MyLispService`, `OllamaQuery.groovy`, and `xxx.groovy` — deployed as live JSON-RPC
    endpoints on every installed server. Exposure was small (nothing is registered with
    `allowWithoutAuthentication`, so all of them require an authenticated console session,
    and the sample `Crud` is hardcoded to a `phone` table this schema does not have), but
    an identity and access product should not ship dead sample code it deleted, and the
    mechanism would have shipped anything else deleted later.

    The fix is a prune rather than the obvious "empty the destination and copy again",
    which is why it sat unfixed. A deployed `WEB-INF/backend` accumulates files no source
    tree contains — `oauth.db`, `DB.sqlite`, `first-admin-password.txt`,
    `last-backup.json`, and **`policy-signing.key`**. Deleting that key invalidates every
    enrolled computer and is recoverable only from backup, so a build must not be able to
    cause it. `Tasks.pruneTree` removes a file only when the source tree that owns it no
    longer has it, never when it matches `RUNTIME_STATE`, and prints every removal. Each
    copy is pruned against its own source so ownership is explicit; `WEB-INF/classes` is
    deliberately left alone, because compiled output is not one file per source and a prune
    there would delete live inner classes.

24. **The server package shipped this machine's secrets.** The WAR — and therefore the RPM
    and the .deb — contained `WEB-INF/backend/application.ini` (the development database
    password), `policy-signing.key` (**the private half of the development policy signing
    key**), `first-admin-password.txt`, `DB.sqlite`, and `last-backup.json`. Verified by
    hashing: byte-identical to the development tree's copies.

    The cause is that `src/main/backend` is both the sources *and*, in development, the
    running server's state directory (`tuxdom-server` sets `STATE_DIR` to it), so
    the server writes its secrets among its own code. `copyTree` staged all of it and
    `createJar` shipped it. The RPM build script's comment — "application.ini is NOT
    staged: it holds the development database password" — describes staging the source
    tree, and the WAR walked straight past it.

    Nothing was *using* the packaged copies: `KissInit` reads
    `/etc/tuxdom/server.ini` and falls back to `application.ini` only when that
    file is absent, which is development. They were never read, only distributed — to
    anyone who obtained the package.

    Fixed in `Tasks.war()`: the files are removed from the staging directory before
    `createJar`, and `assertNoSecrets` reopens the finished artifact and checks. Removal
    alone is easy to defeat by accident; the check is the durable part, in the same spirit
    as the client Makefile's `link-check`. Verified on a real install: the server is
    healthy with no `application.ini` in the WAR at all, its own signing key untouched,
    and the deployed backend now holds only code.

    **The assertion originally did not stop the build.** It printed its refusal and the
    build still exited 0, so a packaging script with `set -e` would have carried on and
    shipped the condemned WAR. It now deletes the artifact as well as exiting non-zero, so
    every downstream step fails even where an exit code is swallowed.

25. **Three tests that could only pass once, or that passed while asserting nothing.** Found
    by re-running suites that had previously been run exactly once each.
    - `upgrade-test.sh` applies migration 5 to the server's real database and left it
      there, and left 0.1.1 installed. A second run therefore upgraded 0.1.1 to 0.1.1
      against a database already at schema 5, and reported four failures that read as
      product regressions. It now puts the server back on 0.1.0 and the schema back to 4
      first — in that order, since 0.1.1 would re-apply the migration and undo the reset.
      Proven by running it twice in a row.
    - `guest-login-test.py` reported **PASS** for the SELinux policy grants when `sesearch`
      was not installed — the only check covering `xdm_t` on a text-mode image, passing
      without asserting anything. It now fails, and `check_fixture` refuses to run at all
      when the prerequisites are missing.
    - The same suite's lockout canary reported "LOCKOUT: local account could not log in"
      when the *supplied password* was simply wrong. A canary that cries lockout for a bad
      credential is worse than none, because the one thing it exists to detect is the one
      thing nobody may ignore. `check_fixture` now proves the local credential with the
      agent running, where this software is not involved, before any vector runs.

26. **`status` said the signing key was fine while the server could not read it.** The check
    verified the file existed and was 0600 — necessary and not sufficient. A key that is
    0600 but owned by `root` cannot be read by the server, which runs as `tuxdom`,
    so nothing can be signed and no computer can enrol or receive an update, while the
    operator's health check printed OK. Found because a test of mine backed the key up as
    root and restored it with `mv`, leaving it root-owned; the server logged
    `AccessDeniedException` at every start and `status` reported the key healthy through
    all of it. `status` now asks the question as the user that has to answer it —
    `runuser -u tuxdom -- test -r` — and names the owner and the `chown` to run.

27. **A rejected certificate was reported as "cannot reach".** When the server's TLS
    certificate is replaced, every enrolled agent correctly refuses it — but the agent
    logged `check-in failed (http 0): no response body` and `tuxdom status` said
    `cannot reach`. Both describe the absence of an answer rather than its cause, and both
    send an administrator to the network for a problem that is entirely local to this
    computer's pinned copy. `tux_response` now carries the transport reason
    (`curl_easy_strerror`), `tux_http_reachable` distinguishes `TUX_REACH_BAD_CERT` from
    `TUX_REACH_NO_SERVER`, and both surfaces say the server is answering but not with the
    pinned certificate — and give the re-join command. Found by
    `tests/vm/operational-hazards-test.sh`, which now asserts the distinction.

28. **Stale compiled classes, and why the obvious prune is wrong.** A deleted `.java` left
    its `.class` in the staging directory and therefore in the WAR — and Kiss discovers
    servlets by annotation scanning, so a deleted `@WebServlet` class still on the
    classpath still registers its endpoint. That is the same shape as item 23, one layer
    down. Matching class files to sources by name is not enough: inner, anonymous and
    local classes have no source of their own (they map to the top-level name before the
    first `$`), and a file may declare a *second* top-level type — `Foo.java` containing
    `class Helper` produces `Helper.class` with no `Helper.java` to find. Deleting that
    breaks the build. `pruneStaleClasses` therefore also scans sources for a declaration of
    the name in the same package and keeps anything it cannot rule out, and refuses
    entirely if more than half the output looks stale, which means the source roots are
    wrong rather than the output. Verified both ways: a secondary top-level class survives
    while its file exists, all of it goes when the file is deleted, and the brake fires on
    a deliberately incomplete root list.

### Not done

Nothing in `docs/failure-matrix.md` is claimed without a test behind it: all 23 rows are
Verified. What remains is a coverage boundary rather than a gap in the product — a
migration interrupted whose transaction the database *cannot* roll back has no test,
because PostgreSQL makes DDL transactional and this schema contains no such migration.
Writing one would take deliberate effort.

Everything else outstanding is Version 2, and deliberately so — see the product plan.
