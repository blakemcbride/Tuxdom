# V2-PLAN — Implementing Version 2

`tuxdom-v2-plan.md` specifies Version 2 as ten phases and
an acceptance demonstration (§47). This document is the implementation plan for it: the
order things get built, what each depends on, what already exists that can be reused, and
what "done" means for each phase.

Version 2 is a second product, not a feature. The V1 work that closed last is roughly the
size of one of these phases. This plan is therefore written to be executed incrementally,
with every phase ending in something demonstrable and under test, in the same way V1 was.

---

# Phase 0 — V1 hardening review ✅ satisfied

The plan asks for this before Version 2 begins, with the exit criterion "Version 1 is
boring to operate."

It is met, and there is evidence rather than an assertion:

- All 23 rows of `docs/failure-matrix.md` are **Verified**; none is claimed without a test.
- The regression is green end to end — phase0–6 (206 checks), agent-api 29, console 45,
  unit 61, fuzz 2M executions under ASan+UBSan, the login suite on Fedora, Debian and
  Ubuntu, six whole-machine suites, and the 49-check acceptance demonstration on freshly
  built machines.
- The defects that review turned up are fixed and recorded (`ApplicationDetails.md` items
  16–28), including three that were security-relevant: the development signing key and
  database password shipping inside the server package, a status panel reporting a signing
  key healthy that the server could not read, and deleted services still being served.

Nothing in V1 is known to be confusing or broken and left that way.

---

# 1. What already exists that Version 2 can build on

Worth knowing before estimating anything:

- **An OAuth 2.1 authorization server.** Kiss ships `org.kissweb.oauth.as` — authorization
  code flow with mandatory PKCE, token endpoint with refresh rotation and reuse detection,
  RFC 7591 dynamic client registration, RFC 8414 metadata, and JWKS, persisted in its own
  SQLite store. **Phase 3 is therefore not "build an authorization server"** — it is adding
  OIDC's identity layer (`id_token`, `userinfo`, discovery) and this product's application
  and access model on top of one that already works.
- **A password hasher with an upgrade path** (`org.kissweb.PasswordHash`), and Argon2id
  already in use for user credentials.
- **`Hmac`, `Hash`, `Crypto`, `ConstantTime`, `RandomUtil`** — everything TOTP and recovery
  codes need except the SHA-1 variant TOTP specifies, which is one `javax.crypto.Mac` call.
- **A signed policy snapshot with a version**, which §43 and §44 describe as the delivery
  mechanism for computer policy. The shape V2 wants is the shape V1 already ships; policy
  settings become additional fields in it.
- **A migration framework** with an explicit registry, and a test that proves an
  interrupted migration rolls back whole.
- **An audit log** with typed events, already used for every administrative action.

---

# 2. Order of work

Dependencies first, then value, then size. The plan's own phase numbers are kept.

| Phase | Depends on | Why here |
|---|---|---|
| 1 MFA and recovery codes | — | Self-contained; the acceptance demo opens with it |
| 9a Administrator roles | — | Needed before MFA policy can say "administrators" meaningfully |
| 2 User portal | 1 | Where enrollment actually happens |
| 4 SSH key management | — | Self-contained, and rides the existing policy snapshot |
| 5 Policy engine | — | The largest subsystem; everything after it depends on it |
| 6 Software policy | 5 | A policy category |
| 7 Inventory and compliance | 5 | Reporting on what policy did |
| 3 OIDC SSO | 1, 9a | Largest external surface; benefits from roles and MFA existing |
| 8 Agent upgrades | 5, 7 | Wants policy and health reporting to be safe |
| 9b Service accounts and API credentials | 9a | Roles first |
| 10 Operational polish | all | Alerts, simulation, explanation, docs, security review |

Two departures from the plan's numbering, both deliberate:

- **Administrator roles move early** (9a). §29's authentication policy screen has a line
  "Administrators: MFA required", and today `is_admin` is a single boolean. Building MFA
  policy against a boolean and then re-doing it once roles exist is wasted work.
- **SSH and the policy engine come before OIDC.** OIDC is the biggest external surface and
  the one most likely to need iteration; the two subsystems that ride machinery V1 already
  has should land first.

---

# 3. Rules carried over from Version 1

These are not negotiable and apply to every phase below:

1. **Nothing is claimed without a test**, and every suite is run twice before it is
   believed. Three V1 suites passed only on their first run; that is now a rule.
2. **Fail closed on authorization, fail safe on availability.** A machine whose server is
   unreachable must still log in the people it already knows. MFA must not become a way to
   lock everyone out of their own workstations when the network is down — see the open
   question below.
3. **Every new failure mode gets a row in `docs/failure-matrix.md`**, with the same four
   fields, and it is Verified before the phase closes.
4. **No secrets in packages.** `assertNoSecrets` already refuses to build a WAR containing
   one; anything V2 adds that lands beside the sources belongs in `NEVER_IN_A_WAR`.
5. **The administrator vocabulary stays People / Groups / Computers / Applications /
   Policies.** §1 lists what an administrator must never need to understand; OIDC flows,
   WebAuthn internals and JWT structure are all on that list.

---

# 4. Open questions to settle before the phases that need them

Recorded now rather than discovered later:

- **Does MFA apply to workstation login, or only to the console and applications?**
  §4 does not say outright. Requiring a TOTP code at a Linux console login is possible
  through PAM, but it interacts badly with the offline cache: a laptop with no network
  cannot validate a time-based code against a server, and validating it locally means
  shipping the TOTP secret to every machine the user may use. The safe default is
  **MFA applies to the console and to application SSO, not to workstation login**, with
  workstation MFA deferred until there is a design that does not weaken the offline story.
  **Implemented that way, and documented in the failure matrix and on the Settings
  screen.** It is reversible: if workstation MFA is wanted later, the design question is
  the offline one, not the plumbing. This is the one Phase 1 item that is a decision
  rather than work.
- **Where does OIDC state live?** Kiss's authorization server persists to its own SQLite
  database. This product has PostgreSQL. Two stores is a backup and restore problem;
  `tuxdom-server backup` currently captures PostgreSQL, the signing key and the
  certificate. Either the AS moves to PostgreSQL or the backup grows to include SQLite.
- **Passkeys need an HTTPS origin and a stable relying-party identifier.** A server reached
  by IP address, which is how V1's own tests reach it, cannot be a WebAuthn relying party.
  Phase 1 covers TOTP and recovery codes; passkeys wait until this is answered.

---

# 5. Phase 1 — MFA and recovery codes

**What gets built**

- Schema: `mfa_credential`, `recovery_code` (§42).
- TOTP (RFC 6238, SHA-1, 6 digits, 30-second step) with a ±1 step window, and replay
  refusal — a code that has been used once is not accepted again inside its window.
- Recovery codes: ten single-use codes, stored hashed like passwords, never retrievable.
- Enrollment: secret issued, QR payload (`otpauth://`) returned, and **not activated until
  a code is verified** — an enrollment that is abandoned halfway must not lock the user out.
- Administrator actions: see whether a user has enrolled, reset MFA, invalidate recovery
  codes. Never see the secret after enrollment (§4.1).
- Authentication policy (§29) as organization settings: MFA optional, required for
  administrators, or required for everyone.
- Audit events for enrol, verify failure, reset, recovery-code use, and code exhaustion.

**Done so far**

- `Migration005Mfa` and the matching tables in `schema.sql`, so a fresh installation and
  an upgraded one land in the same place. Verified both ways: the migration applied to the
  development database and created both tables, and `phase0` builds a fresh database from
  `schema.sql` and passes 33/33.
- `com.tuxdom.auth.Totp` — RFC 6238, SHA-1, six digits, thirty-second step, ±1 step
  window, replay refusal by recorded step, `otpauth://` provisioning URI, and recovery-code
  generation from an alphabet with no look-alike characters.
- `tests/unit/totp-test.sh` checks it against **RFC 6238's own published vectors**, which
  is the only check that means anything here: an implementation that is self-consistent but
  disagrees with the RFC produces codes no authenticator will match, and that failure is
  indistinguishable from the user typing the wrong code. All six vectors pass, plus replay
  refusal, the skew window, and rejection of a code three steps old.

**A collision found while doing it.** `upgrade-test.sh` injects a throwaway migration, and
it was numbered **5** — the next real number. Adding the real migration 5 would have
collided with it. The test migration is now 900, far above anything real, and the test
reads the base version out of `MigrationRegistry` instead of hardcoding it, so the next
migration cannot break it either. Any database that ran the old test migration sits at
version 5 with the wrong meaning and will skip a real migration 5 silently — the
development database did exactly that, and had to be reset to 4 before the MFA tables
appeared. Test machines carrying that state need the same reset.

**Also done: the service layer and the two-step sign-in.**

- `MfaService` — enrollment with confirmation, recovery-code issue and single-use
  redemption, administrator reset, and the policy question "does this account need a
  second factor". `MfaChallenge` holds the state between "your password was right" and
  "and here is your code": short-lived, single-use, in memory, and deliberately not a
  session, since a session is what the caller is trying to obtain.
- `Settings.MFA_REQUIREMENT` — the three choices of §29 as one closed vocabulary
  (`OPTIONAL`, `ADMINISTRATORS`, `EVERYONE`) rather than independent switches, so an
  administrator can read the organization's requirement in one line and be right.
- Audit events for enrolment, verification failure, reset, disable, recovery-code use,
  reissue, and exhaustion.
- `tests/api/mfa-test.sh` — 23 checks, twice, with codes computed by an **independent**
  Python implementation of RFC 6238 rather than by the code under test.

**Two things the work turned up**

*Kiss's login cannot ask a second question.* When `Login.login` returns null the framework
replaces the entire response with "Invalid login", so a challenge placed in the response
never reaches the browser. The application therefore owns its own door,
`services/Mfa.beginLogin`. That creates the real hazard -- **two doors into the same
room** -- so both call `ConsoleAuth`, one copy of the password, enabled, and
administrator rules, and Kiss's door refuses a password-only sign-in for an enrolled
account rather than merely being the door the console does not use. The suite asserts
that door is not a bypass.

*`count(*)` is a bigint.* `getInt` refuses it, which threw inside the status call and made
eight downstream assertions fail for reasons unrelated to what they tested. `fetchCount`
is the framework's own idiom and handles it.

**And the console surface**

- `screens/Security` — "Your sign-in": enrollment, the setup key, code confirmation,
  recovery codes shown once, regeneration, and turning it off. **No QR code**: drawing one
  needs a library this console is not allowed to fetch (a strict CSP blocks external
  hosts, which is the correct trade), so the setup key is shown for manual entry, which
  every authenticator application accepts. A server-side QR encoder is the way to add it
  later.
- The §29 requirement on the Settings screen as one choice of three, with the sentence
  that says it governs the console and not workstation login.
- Six new rows in `docs/failure-matrix.md`, all **Verified** — abandoned enrollment,
  required-but-nobody-enrolled, a lost authenticator, a code seen by someone else, the two
  login doors, and the offline case.

**Phase 1 is complete except for one thing that is not mine to decide** — see the lockout
question below. The default is implemented and documented: MFA governs the console, not
workstation login.

**Status: 29 checks in `tests/api/mfa-test.sh`, run twice; RFC 6238 vectors in
`tests/unit/totp-test.sh`; console 45, agent-api 29, phase0/2/3 green.**

---

# 6. Phase 9a — Administrator roles ✅ done

§30's four predefined roles, and its instruction not to build a general permission editor.

**What was built**

- `Migration006AdminRoles` and matching `schema.sql`: `admin_role`,
  `admin_role_assignment`, seeded with System Administrator, User Administrator,
  Computer Administrator and Auditor.
- `AdminRoles` — **what each role may do lives in code, not data.** The capability
  vocabulary is closed, for the same reason V1's access permissions are: a fixed set can
  be read and checked, and a set that grows on demand becomes the framework for describing
  every possible permission that the product plan warns against twice. The complete answer
  to "who can do what" is one file.
- `require()` throws rather than returning false. A caller who forgets to check a boolean
  has written a security bug that looks like ordinary code; an exception cannot be ignored
  by accident.
- `requireMayModifyUser()` — §30 says a User Administrator "cannot modify system
  administrators", which is a rule about the *target*, so it cannot be a capability alone.
- `services/Roles` — assign, revoke, and read. It cannot create a role or change what one
  means.
- Guards at `Users.create/setEnabled/setPassword/setMembership/update/delete` and
  `Settings.update`.

**Two lockout rules, both deliberate**

- **Every existing administrator becomes a System Administrator on upgrade.** Without it,
  an upgrade leaves everyone holding a boolean that no longer means anything, unable to do
  anything — including grant themselves the role that would fix it. Same reasoning as
  Migration004 seeding one permissive access rule.
- **The last System Administrator cannot be demoted**, by anyone, including themselves.
  Somebody has to be able to change settings and administrators, or the installation is
  locked out of its own configuration with no way back.

A third case had to be handled outside the migration: `schema.sql` runs *before*
`Bootstrap` creates the first administrator, so its seeding matches nothing on a fresh
install. `Bootstrap` now assigns the role itself, or a new installation would have an
administrator who can reach the console and do nothing once inside.

**Status: 14 checks in `tests/api/roles-test.sh`, run twice.** The suite asserts the
refusal is real by reading the setting back — a refusal that still writes is worse than no
check at all.

**Exit criteria**

- The console requires a second factor when policy demands one, and does not when it does
  not.
- A user can enrol, and cannot complete enrollment without proving the code works.
- A recovery code works exactly once.
- An administrator can reset a user's MFA and the audit log says who did it.
- The V1 regression is still green, and the new behaviour has failure-matrix rows that are
  Verified.
- **The lockout question is answered in writing**: what happens to a user with MFA required
  whose authenticator is lost, and to a machine that cannot reach the server.


---

# 7. Phase 2 — The user portal (partial) and §28 password policy ✅

§8 asks for a portal that is "deliberately small". The parts that do not depend on later
phases are built; passkeys, applications and SSH keys arrive with the phases that build
them.

**What was built**

- `PasswordPolicy` — §28's rules, and pointedly not the ones it warns against. Length and
  breach detection; **no composition requirements**, because those push people toward
  `Password1!` and toward writing passwords down, which lowers the strength of the
  passwords actually in use while raising the apparent strength on a screen.
  Compromised-password detection is a local list rather than a public breach service: the
  usual implementation sends every password an organization sets, even k-anonymised, to a
  third party — from a server whose entire purpose is that credentials stay inside the
  building.
- `services/Profile` — the caller's own account, self-service password change, and their
  own sign-in history read out of the audit log rather than a second table that would
  drift from it. **There is no user id parameter anywhere in the file**, which is what
  makes it safe for someone with no administrative role.
- The minimum length as a Settings row, with a floor below which length stops being the
  protection it is relied on to be.

**Changing your own password requires your current password**, even though the caller is
already signed in. A session left open on an unattended machine is the ordinary way an
account is taken over, and without this the takeover becomes permanent in one click.

**Status: 27 checks in `tests/api/profile-test.sh`, run twice.**

**Sessions, §37 — done.** `Migration007Sessions` adds a register of web sessions, and
`Sessions` plus `SessionGuard` make revocation **immediate rather than eventual**. The
easy implementation would lean on Kiss re-validating every couple of minutes, which leaves
a revoked session working for up to that long — and the reason somebody presses "sign out
that session" is usually that they believe another person is using it. So the check runs
from the connection preparer, on every authenticated request, before any service method.
It lives there rather than in each service because a check every service must remember is
one a new service will forget, and the forgetting looks like ordinary code.

A person can see their sessions with the current one marked, sign any of their own out,
and cannot touch anybody else's — which would be a denial of service dressed as a security
feature. `Sessions.revokeAllFor` is the administrator half of §37.

---

# 8. Where this stands

| Phase | State |
|---|---|
| 0 V1 hardening review | ✅ satisfied, with evidence |
| 1 MFA and recovery codes | ✅ done, 29 checks + RFC vectors |
| 9a Administrator roles | ✅ done, 14 checks |
| 2 User portal | ✅ password policy, profile, password change, login history, sessions |
| 4 SSH key management | ✅ done end to end -- a real SSH login with a central key |
| 5 Policy engine | ✅ enforced end to end: policy → machine → reverted on delete |
| 6 Software policy | ✅ installs and removes, verified under SELinux enforcing |
| 7 Inventory and compliance | ✅ real inventory from a real machine; faults detected and cleared |
| 3 OIDC SSO | ✅ id_token verifies against the published JWKS; group access end to end |
| 8 Agent upgrades | ✅ a broken agent published to a real machine rolled itself back |
| 9b Service accounts and API credentials | ✅ read-only scoped tokens; cannot log in by construction |
| 10 Operational polish | ✅ alerts, dashboard, simulation, explanation, diagnostics, docs, security review |

**All eleven phases complete.** The policy engine (§11–17: definitions,
inheritance, effective-policy calculation, versioning, simulation, rollback, compliance
reporting) is larger than everything built so far, and SSH key management touches the C
client and the signed policy snapshot rather than the server alone.


---

# 9. Phase 4 — Central SSH keys (server side) ◑

§9. A person registers public keys centrally, existing access rules decide which computers
they may reach, and the keys travel in the signed policy snapshot.

**What was built**

- `Migration008SshKeys`: `ssh_public_key`, an `ssh_enabled` switch per person, and **one
  more member of the closed permission vocabulary** — `SSH`, alongside LOGIN/DENY/SUDO.
  §10 expands the vocabulary and warns against a generic ACL engine, so this adds exactly
  one value and rewrites the check constraint rather than dropping it.
- `SshKeys` (validation) — the format, the base64, and the type *inside* the blob compared
  with the type in the prefix, because a line assembled by hand or truncated in the middle
  passes base64 alone. A key accepted here and found malformed later does not fail at
  registration; it fails at three in the morning when somebody cannot reach a server.
- **A pasted private key is refused by name.** That is how the mistake is actually made,
  and "invalid input" would leave somebody pasting it again.
- `services/SshKeys` — self-service registration (it is the public half; requiring an
  administrator is what makes people copy `authorized_keys` around instead), removal, and
  the §9.2 per-person switch.
- The policy snapshot carries `canSsh` and `sshKeys`, **only for computers the person may
  actually reach** — sending everybody's keys everywhere would turn a policy snapshot into
  a directory of who could try which server.

**Why SSH is its own permission.** §9.2 requires that all of a person's SSH access can be
switched off without touching their desktop login. That is only possible while the two are
different decisions; folding SSH into LOGIN would make them one, with no way back.

**Status: 21 checks in `tests/api/ssh-keys-test.sh`, run twice.** The keys are generated by
`ssh-keygen` rather than written by hand, and the fingerprint the server computes is
asserted equal to the one `ssh-keygen -lf` prints — otherwise a person cannot match what
they see in the console against their own machine.

**The agent side, and the end-to-end proof.**

`tuxdom ssh-keys <user>` is an `AuthorizedKeysCommand`, and its shape is dictated by
what sshd does with it. **It must never print anything but keys** — a diagnostic on stdout
is offered to sshd as a public key. Errors go to stderr, and **it exits 0 even when it
fails**: a non-zero exit makes sshd refuse the connection outright, and this command
failing must never be able to lock people out of a machine whose local accounts are fine.
It reads the signed policy directly rather than asking the agent, for the same reason NSS
falls back to the cache — a machine that cannot reach the server must still admit the
people it already knows.

The drop-in keeps `AuthorizedKeysFile` in play, so a local account's own
`~/.ssh/authorized_keys` still works. Same rule as `files` first in `nsswitch.conf`:
nothing central may take away a way in that already existed.

**Verified on a real machine, SELinux enforcing:** mary registered a key, an SSH access
rule was created, and she logged in over SSH with **only** that key and no
`authorized_keys` file anywhere. Then SSH was switched off for her centrally — the keys
stopped being served, SSH was refused, **and her ordinary login still worked**, which is
exactly what §9.2 asks for.

**Three things that only an end-to-end test could find:**

1. `/var/lib/tuxdom` was `0700`, so the unprivileged user sshd runs the command as
   could not traverse it to read the (already world-readable) policy. Now `0711` — traverse
   without list — and the offline credential cache beside it keeps its own `0600`, which
   was verified to still be unreadable by that user.
2. **A reload of sshd is not enough**; it needs a restart. `sshd -T` printed the new
   setting while the running daemon went on refusing central keys with no message saying
   why — configuration that looks applied and behaviour that has not changed. Both the RPM
   and the .deb now restart the ssh server on install, and only if it is already running.
3. The `Access` service and screen validated a permission list that did not include SSH,
   so the rule could not be created through the console at all.

---

# 10. Phase 5 — The policy engine (server side) ◑

§§11–15. A policy is a named set of settings from a **fixed catalogue**, assigned to all
computers, to computer groups, or to individual computers, resolved with the most specific
assignment winning.

**What was built**

- `SettingCatalog` — the catalogue, in code. §11 says policies "must not become a
  general-purpose configuration language", so what a setting *is* lives in one readable
  file and the schema records only which of them a policy sets. A catalogue an
  administrator can extend from the console is a configuration language with extra steps.
- Each entry carries an **`enforced` flag**, and the console shows it. A setting the
  console offers and no agent applies is worse than one that does not exist: it tells an
  administrator their fleet is configured when it is not. Four of the seven are honestly
  marked unenforced today.
- `Migration009Policies` — `policy`, `policy_setting`, `policy_assignment`. The assignment
  table deliberately mirrors `access_rule_target`: same three shapes, same discriminator,
  because an administrator who has learned how access rules reach machines already knows
  how policies do.
- `EffectivePolicy` — §14's three-level precedence as three passes in that order, because
  the order *is* the rule and should read as the order.
- **Every value carries its origin**, computed together with it. §15 wants "15 minutes,
  from Standard Security" and says an administrator should never calculate inherited
  policy by hand. A separate explanation could disagree with the policy actually sent, and
  an explanation that can be wrong is worse than none.
- The policy snapshot carries the resolved settings (§43), so the agent applies what it is
  told and never reconstructs inheritance — the same division of labour as access rules.

**Status: 15 checks in `tests/api/policy-test.sh`, run twice.** The suite creates its own
computer group rather than borrowing one: the first run silently skipped the middle
precedence level because the server had no computer groups, and precedence tested at two
of its three levels has not been tested.

**The agent side, and four defects only the machine could find.**

`tux_policy_apply_settings` writes one sshd drop-in, atomically (temp file plus rename, so
an interrupted apply leaves the previous configuration rather than half of the new one —
sshd refuses to start on a truncated file, and a machine whose ssh server will not start
cannot be reached to fix it). It writes only when the value actually differs, so an
ordinary check-in does not restart sshd every few minutes.

**Verified end to end**: the machine's own setting, then policy enforced
(`permitrootlogin yes`), then the policy deleted and the machine's own setting restored.
That is §5's exit criterion — one security setting enforced across a group.

1. **The systemd sandbox blocked it.** `ProtectSystem=strict` made `/etc` read-only. The
   agent said "Read-only file system" and named the file, which is why it took a minute
   rather than an afternoon. `ReadWritePaths` now names exactly the one directory.
2. **SELinux blocked it, silently.** `tuxdom_t` could not write `etc_t`, and the
   denial was `dontaudit`-suppressed — `runcon` reproduced it in one command. The grant is
   to **one file with its own type**, not to `etc_t`: the obvious rule would let this agent
   rewrite fstab and every other service's drop-ins, and a management agent that can
   rewrite `/etc` is a remote root shell with extra steps.
3. **`StateDirectoryMode=0700` silently undid the SSH-keys fix.** systemd re-applies it on
   every start, so the 0711 set in tmpfiles.d lasted until the next agent restart — the SSH
   key feature would have broken later, at a restart rather than at the change that caused
   it.
4. **The catalogue defaults were being pushed as instructions.** With no policy at all, an
   agent applied the default for `sshRootLogin` and switched root SSH off. Defaults exist
   so the console can show a complete Effective Policy view; they are not decisions. Only
   settings somebody actually set are sent now.

**And two lockouts, both mine, both instructive.** Applying `sshRootLogin=false` cut off
the root-SSH path this session was using to manage the machine; recovery was the serial
console. The second was worse and is now fixed: the agent applied its **cached** policy at
startup before checking in, enforcing a stale answer for the seconds before the fetch
completed. It no longer applies anything at startup — the check-in that immediately
follows does it, and a machine that boots offline keeps what it has, which is the fail-safe
direction.

The setting's help text now names the hazard before an administrator can hit it, and
`docs/failure-matrix.md` carries the row.
---

## Phase 6 — software installation policy (§18–21)

A policy may require software and, conservatively, prohibit it. Verified on a real
Fedora machine with SELinux **enforcing**:

```
start:  tcpdump absent, telnet installed
        software: policy requires tcpdump; installing
        software: installed tcpdump
        software: policy prohibits telnet; removing
        software: removed telnet
end:    tcpdump installed, telnet gone,  0 SELinux denials
```

**Installing and removing are not mirror images, and that is the design.** Installing
goes through dnf/apt, which resolve dependencies — asking for git and getting git's
libraries is the point of a package manager. Removing deliberately does **not**:
`dnf remove telnet` will take out anything that depends on telnet, and the administrator
who typed "telnet" into a policy did not agree to that. Removal goes through `rpm -e` /
`dpkg --remove`, which refuse outright when another package depends on the target.
That refusal is the feature — §20's "safe subset of package-removal operations" is
exactly *remove what nothing needs, and decline the rest with a message somebody can act
on*. Verified: prohibiting `git-core` (which `git` and `git-core-doc` require) left both
installed and reported "something else on this computer depends on it. Remove the
dependent software first, or take git-core out of the policy."

**Logical names, because a policy reaches a mixed fleet.** The JDK is
`java-21-openjdk-devel` on Fedora and `openjdk-21-jdk` on Debian; an administrator who
types either has written a policy that silently does nothing on half the fleet. Both
names travel in the policy document and **the agent picks**, because the agent knows
which package manager it has and the server only knows what a machine claimed at
enrollment.

**Software inherits by union, not override.** "All computers: Firefox" and "Developers:
git" must produce both. Settings override — a screen lock cannot be 15 and 30 minutes —
but lists do not, and treating software like a setting would drop one silently while
each policy still looked right on its own screen. Precedence applies only to a genuine
conflict (required here, prohibited there), where the more specific assignment wins.

**Never removed, checked twice.** `openssh-server`, `systemd`, `sudo`, the kernel, and
this system's own client are refused when the policy is written *and* again by the agent
before it acts. The server's copy protects an administrator from a typo; the agent's
copy protects the machine from the server — the property that matters if the server is
ever wrong, compromised, or simply newer than the agent.

### What only the machine could find

1. **"No supported package manager was found" — on Fedora.** `access(path, X_OK)` asks
   SELinux "may I execute this?", and the answer was no, so dnf appeared not to exist.
   Detection now asks `F_OK`: the agent never execs the package manager itself, so
   existence is the honest question.
2. **Enforcement tied to change — the same bug twice.** The reconcile was written
   "deliberately outside the policy-changed branch", with a comment saying so — inside
   a function that only runs when the server's version differs. A package removed by
   hand from a machine whose policy never changes would never have come back.
3. **"I could not check" read as "not installed".** `rpm -q` was blocked, so a
   prohibited package looked absent and was silently left alone. The check is now
   tri-state; not knowing is sayable, and the agent does nothing rather than guess.
4. **`RuntimeMaxSec=` is ignored on `Type=oneshot`** — systemd said so in the journal.
   The ceiling on a package manager hanging against an unreachable mirror was being
   discarded: correct in the source, absent on the machine. It is `TimeoutStartSec=` now.
5. **A stray `tuxdom-agent --version` did the first "successful" install.** The
   agent ignores unknown arguments and starts a full daemon, so a timed-out diagnostic
   command left an *unconfined* agent running for twenty minutes. It installed the
   packages while the real, confined service was failing every exec — the feature looked
   like it worked, twice, for the wrong reason. Only checking which PID did the work
   found it. Fixed: `--version` and `--help` answer and exit, and any other argument
   exits 2. A daemon started by accident is worse than an error message.

### The SELinux policy, and what it costs

Every rule came from a denial on a real machine. The transient-unit design paid for
itself here: because PID 1 runs dnf in dnf's own domain, the policy needs nothing about
writing `/usr`, resolving dependencies, or reaching the network.

`system { start }` against `init_t` — the right to ask systemd to run a unit — is the
privilege the whole feature rests on. No arrangement of helper binaries removes it; they
only move it somewhere less obvious. It is granted in one place with its name on it.

A close-on-exec pipe now carries the child's `errno` back from a failed `execv`. Without
it every failure looked identical — "status 127" was equally consistent with the program
being absent, the agent lacking permission, and the sandbox blocking the syscall. It
turned an afternoon of guessing into one line: `cannot run /usr/bin/systemd-run
(Permission denied)`.

---

## Phase 7 — inventory, search and compliance (§22–24)

Verified against a real Fedora machine reporting to a real server:

```
hostname    sd-acct1          cpuModel   Intel(R) Core(TM) i9-14900KF
osName      Fedora Linux 44   cpuCount   2         memory   1.9 GB
kernel      6.19.10-300       storage    19.9 GB   free     18.6 GB
primaryIp   192.168.122.71    packages   500       security updates  0
```

Then faults were injected and the findings read back:

```
- [DISK_FULL]        1.6 GB free of 19.9 GB (8%).
- [PACKAGE_MISSING]  Required software "zzznotarealpackage" (ComplianceProbe) is not installed.
- [POLICY_STALE]     Running policy version 47; the current version is 49.
```

and then repaired — disk freed, policy deleted — and the computer returned to
`COMPLIANT` with no findings. **Detection and recovery both, because a compliance
system that never clears is as useless as one that never fires.**

**No query language.** §23 says "use ordinary filters… a special query language is
unnecessary," so `search` takes four named filters answering the plan's own four
questions. A query language must be learned, documented, escaped, and defended against
injection, to replace four drop-downs.

**Every finding carries its reason.** "Needs Attention" alone is an instruction to go
and find out — the work the administrator installed this system to avoid. There is no
severity score and no compliance percentage either: a number invites an organization to
watch the number rather than fix the machines.

**Cheap facts every check-in, expensive facts rarely.** CPU, memory, disk and address
are system calls. Counting packages enumerates the package database and asking about
security updates reaches every configured repository — doing that every five minutes on
every computer is a self-inflicted denial of service against your own mirror. Those run
at most every six hours, and the last answer is reported in between. A stale package
count is fine; an agent that hammers the network to keep it fresh is not.

### What only the machine could find

1. **`statvfs("/")` and `/proc/cpuinfo` were both denied by SELinux**, so disk and CPU
   arrived empty from a machine that plainly had both — and *nothing said why*. Worse
   than a missing field: the nearly-full compliance rule cannot distinguish "no disk
   data" from "plenty of space", so a rule whose input is blocked reports every machine
   as fine. Both are granted now, and the agent logs when collection fails.
2. **`'0'` is a String in Groovy, not a char.** The version comparison compiled, ran, and
   returned zero for every component — so every version compared *equal* and "show
   computers with outdated agents" silently excluded the entire fleet while looking like
   a filter that simply matched nothing. Caught only because the test asserts the filter
   must actually match something, not merely return successfully.
3. **Policy edits turned the whole fleet red.** Every computer is behind by one version
   the instant a policy is saved, so the dashboard filled with alarms about machines that
   had not been *asked* yet — the exact noise §24 exists to prevent, triggered by the one
   action most likely to bring somebody to the dashboard. A 15-minute grace period, well
   over the check-in interval, means a computer is only reported as stale once it has had
   a fair chance to catch up.

---

## Phase 8 — coordinated agent upgrades (§25–27)

This is the one feature that can take a fleet's logins away, so it was tested the
only way that means anything: **a deliberately broken agent was published to a real
machine and the machine had to survive it.**

```
23:44:56  upgrade: fetching agent 0.7.0
23:44:57  upgrade: installing agent 0.7.0
23:46:05  upgrade: agent 0.7.0 is installed; this process was replaced during its own upgrade
23:46:05  upgrade: verifying agent 0.7.0 (was 0.6.0)
23:46:05  upgrade: the new agent is running but does not answer name lookups; logins would fail
23:46:05  upgrade: rolling back to rollback-0.6.0.rpm
23:46:10  upgrade: agent 0.7.0 was rolled back on this computer and will not be installed again
23:46:12  upgrade: rolled back to 0.6.0 successfully
          FINAL: 0.6.0 installed, agent active, serving lookups
```

The server recorded `ROLLED_BACK — The new agent did not answer name lookups.`

**The self-test asks the question that matters.** Not "is the process running" or "does
systemctl say active" — both are true of an agent that starts cleanly and answers
nothing, which is exactly the failure that locks everybody out. It performs a real name
lookup over the real NSS socket, the same path a login takes.

**Package authenticity reuses the signature that already exists.** The SHA-256 travels
inside the Ed25519-signed policy document the agent already verifies, so substituting a
package means forging the organization's signature. No second key to distribute,
protect, and get wrong.

**"Notify me first" installs nothing**, a staged rollout offers nothing until an
administrator advances it, and redefining the stages resets the counter — an old number
against a new list means a different set of computers than anyone approved.

### Four defects, each found only by breaking a real machine

1. **The verifier died with the thing it was verifying.** Forking was the obvious
   choice; systemd kills the whole control group when a service stops, so the verifier
   was killed alongside the crash-looping agent it had been sent to check — *every five
   seconds, forever*. The machine sat restarting a broken agent with nothing to stop it.
   The verifier now runs as its own transient unit, a child of PID 1.
2. **The upgrade killed the code that records it.** The "pending" marker was written
   after the install — but the install replaces this binary and restarts the service, so
   that line never ran. The upgrade completed and the self-test was silently skipped:
   the one check protecting the fleet was the one thing the upgrade removed. It is
   written before the install now.
3. **A rolled-back version was reinstalled immediately.** The backoff lived in memory,
   in the process being replaced by the very upgrade it was meant to refuse. The machine
   looped: install, verify, roll back, restart, install again. The refusal is now a file
   that survives the upgrade that created it.
4. **`systemd-run --wait` reported success for a unit that failed.** SELinux denied it
   `status` on the transient unit, so it had no exit code and said nothing was wrong —
   and the log read `upgrade: rolled back successfully` while the broken agent stayed
   installed. A denial that turns a failure into a success is the most expensive kind
   there is, because every check downstream then reasons from a false premise. Fixed
   twice over: the SELinux grant, and the rollback now asks the package manager what is
   actually installed rather than trusting an exit status.

### And one in the framework, which was worse

Setting the update mode returned success and changed nothing. The audit record's
`target_type` was `AGENT_UPDATE_MODE` — seventeen characters into a `varchar(16)`.
PostgreSQL aborted the transaction; `Audit` caught the exception so a failed audit write
would not break the operation being audited; and the two together silently discarded
**everything the caller had done** while telling it that it had worked. Inside the
transaction the setting read back correctly. One character.

`Audit.log` now trims every value to its column width and logs when it does. A truncated
audit record is a small loss; an operation that reports success and did not happen
destroys trust in every other record in the system.

---

## Phase 9b — service accounts and API credentials (§31–32)

**"Cannot perform interactive desktop login" is structural, not a flag.** A boolean on
the user table would express it as a rule every code path has to remember — the policy
builder, the access-rule evaluator, NSS, PAM, the home-directory creator. Forget it in
one and a service account becomes a login on every computer in the organization.

Service accounts live in their own table. They have no uid, no home, no shell, and
nothing puts them in a policy document. The test asserts the *absence*: not in the user
list, not in any computer's effective policy. There is no code path to forget.

**Every API permission is read-only, deliberately.** A write scope means a long-lived
bearer token, sitting in a script or a CI system, that can create users or change
policy — a more powerful credential than any administrator password here. Passwords
expire, can require MFA, and belong to somebody who notices when they stop working; a
token in a config file has none of those properties. §32's own example is an export, and
read scopes cover it. The console says so explicitly rather than leaving an
administrator hunting for the section that grants writing.

**Shown once is enforced by never having it again.** The token is returned from `issue`
and stored nowhere — not a column, not the audit detail, not a log line. The test
searches the listings and the audit log for the token it was just given and requires
zero hits. Only an 11-character prefix is kept, enough to tell two credentials apart.

Verified: granted scope 200, ungranted scope 403, invented token 401, disabled account
401 (and 200 again on re-enable), revoked credential 401, expired credential 401, unknown
endpoint 404.

### The defect worth recording

An expired credential was refused — with **HTTP 500**. `Record.getDateTime` casts to
`Timestamp` and these columns are `DATE`, so a routine condition threw a
`ClassCastException`. It failed closed, which is the right direction and is why the test
still showed a refusal, but the caller was told the server was broken rather than that
their credential had expired. A security check that works by throwing is one refactor
away from working by accident: the test asserts the specific status, not merely
"not 200".

---

## Phase 3 — OpenID Connect single sign-on (§6, §7, §7.1)

The exit criterion is that "a modern internal web application can delegate login
completely to the central server", so the test behaves like one: it discovers the
endpoints, runs the authorization code flow with PKCE, exchanges the code, and
**verifies the RS256 signature against the published JWKS** using a real crypto
library — the step an OIDC client actually performs, and the one that fails if anything
about the key, the encoding, or the signing is subtly wrong.

```
groups claim: ["zzprobeaccounting"]      signature: verifies, iss/aud/nonce correct
```

**No second permission model.** §7.1 says application access uses the groups that
already decide computer access, so `application_access` reads the same
`user_group`/`sd_group` tables. Verified as a sequence, not a state: a user outside the
group is refused → added to the group, they get in → the group name arrives in the
id_token → removed from the group, refused again. An organization that has decided who
is in Accounting has already decided who may use the accounting system.

**Authorization code with PKCE, and nothing else.** No implicit flow (tokens in URLs end
up in browser history and server logs), no password grant (it asks every application to
handle the user's actual password, the one thing SSO exists to prevent). The test asserts
the discovery document offers neither — supporting them "for compatibility" would mean
the weakest option is always available to whoever reads the metadata first.

**Redirect addresses match exactly.** Wildcards are refused at registration with an
explanation, not accepted and quietly ignored. An unregistered address is refused *on
this server's own page* rather than redirected to with an error attached — bouncing a
browser to an unverified URI is itself the open redirect being guarded against.

Also verified: a code cannot be used twice, a wrong PKCE verifier is refused, a wrong
client secret is refused, an application with no grants reaches nobody (not even an
administrator), a disabled application issues no code, and the client secret cannot be
read back after registration.

**Not `ConsoleAuth`.** That requires an administrator, which is right for the console and
wrong here — most people who use the accounting system are not administrators of the
identity server, and requiring it would make single sign-on useless to everyone it is
for. The password check itself is the same code.

### Two defects, one of them mine twice over

1. **`display_name`, not `full_name`.** The token endpoint threw a 500 on a column that
   does not exist. Found immediately because the test exercises the whole flow rather
   than each endpoint in isolation.
2. **`GROUPS` is a bash built-in array.** The test assigned to it, bash ignored the
   assignment, and `$GROUPS` read back as `1000` — this developer's own gid. The test
   reported that the id_token was missing its groups claim while the token was perfectly
   correct, and I went looking through the server for a bug that was never there. A test
   that fails for a reason outside the product is worse than no test: it sends you to
   debug code that was never wrong. The variable is renamed and the reason is written
   down next to it.

---

## Phase 10 — operational polish (§34, §35, §41)

The exit criterion is that "Version 2 remains as understandable to operate as Version 1
despite having substantially more capability", which no test can assert directly. The
way it was pursued is by **not adding operational surface**: no new daemon, no queue, no
scheduler, no alert lifecycle, no notification framework. The list of things that can be
misconfigured is close to what it was.

**Alerts are computed, never stored.** No alert table, no raise, no clear, no
acknowledge. Those exist to manage a record's lifecycle, and a record has a lifecycle
only because it can outlive the thing it describes — which is exactly the failure that
teaches people to ignore alerts. Fix the machine and the alert is gone, without anyone
remembering to dismiss it. One alert per *kind*, never per computer: §34's own examples
are counts, and twelve notifications about twelve silent machines is the same
information arranged so nobody reads any of it.

**Nothing is emailed when there is nothing to say.** A digest that arrives every morning
saying all is well is how an organization learns to filter these into a folder nobody
opens — at which point the one that matters is filtered too.

**Simulation changes nothing** (asserted: the effective policy is unchanged afterwards),
and **explanation walks the resolver's own order**, so the explanation cannot disagree
with the value — a wrong explanation is worse than none.

**Diagnostics check by doing**: they sign a policy, write to the database and read it
back, and compare the schema against what the code expects. A diagnostic that reports
what a setting *says* is how a server passes its own health check while being unable to
serve a single computer.

Delivered: `docs/operating-tuxdom.md` (the five-minute check, what will bite you,
what to do when a computer stops working, and what this system deliberately will not do)
and `docs/security-review-v2.md`.

### The security review found real things

**Seventeen state-changing service methods performed no authorization check.** Console
access already required an administrator, so this was not reachable by an ordinary
user — but roles exist precisely to limit an administrator's reach, and an Auditor whose
entire capability is `VIEW` could have created groups, disabled computers, and deleted
access rules. Worst was `Mfa.resetForUser`: it takes a user id from the request and
removes that user's second factor, so an Auditor could have stripped a System
Administrator's MFA and then needed only their password.

Confirmed by experiment, not by reading — an administrator with **no roles at all**
created a group successfully. Fixed, and the ten-line script that found it is now
`tests/unit/authorization-test.sh`, run with every regression. Turning the pass into a
test immediately found two more the pass had missed.

### And two mistakes of my own, both worth recording

1. **I overwrote the existing Version 1 `Dashboard.groovy`** by writing a new file at
   that path without checking what was there. The front end reads seventeen specific
   fields; my replacement returned three. Caught by the console test, restored, and the
   Version 2 alert list now *feeds* the Version 1 attention panel rather than replacing
   it — so there is one definition of "needs attention" instead of two that can
   disagree.
2. **My own security experiment left a second administrator behind**, which let the
   console test's "refuses to remove the last administrator" check demote the real admin
   — and then nobody could log in. The test was right; the database was dirty. Worth
   noting because it is the failure mode this system is *for*: an account that should
   have been the last administrator was not, and nothing said so until login stopped
   working.
