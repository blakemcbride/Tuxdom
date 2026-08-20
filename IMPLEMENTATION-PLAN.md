# Tuxdom
## Version 1 Implementation Plan

This document is the **engineering** plan. It answers *how* to build what
`tuxdom-plan.md` describes. That document remains
authoritative on scope, product behavior, and what must **not** be built; where the two
disagree about *what*, the product plan wins.

Product name / command name: **`tuxdom`** (per product plan §19–20).

---

# 0. Locked Decisions

These were settled before writing this plan. Everything below assumes them.

| Decision | Choice | Consequence |
|---|---|---|
| Server stack | **Kiss framework** (Java 21, Tomcat, PostgreSQL 18) | Reuses the SvnHub/LLMChat pattern; `bld` build; upstream-sync discipline applies |
| Client agent | **All C** — daemon + PAM + NSS modules | Smallest footprint, no runtime on managed machines; highest implementation care required |
| First target | **Fedora 44** (server and client), RPM | Develop on real hardware; SELinux + `authselect` risk moves to Phase 0 |
| Second target | Ubuntu 24.04 LTS / Debian stable, `.deb` | Phase 6, after the architecture is proven |

Client dependencies: **libcurl** (HTTPS), **OpenSSL 3** (Ed25519, hashing), **jansson**
(JSON), **libargon2** (offline verifier), **libselinux** (file labeling), **libpam**.
Note the hard rule in §4.2: the NSS module links **none** of these.

---

# 1. What the Product Plan Leaves Open

The product plan is complete on *what* and deliberately silent on *how*. Six questions
must be answered before code is written, because each is expensive to change later:

1. **UID/GID allocation strategy** — the product plan flags this itself (§9) as
   "should be decided early because changing it later could be disruptive."
2. **How NSS resolves central users** — a classic NSS module vs. systemd `userdb`.
3. **How the agent API authenticates machines**, given Kiss's session model is built for
   humans in browsers.
4. **How PAM/NSS configuration is installed** without ever hand-editing `/etc/pam.d`.
5. **How TLS trust is bootstrapped** for an internal-only server (product plan §18).
6. **How sudo rights are enforced locally** without rewriting `sudoers` on every change.

§3 through §8 answer all six.

---

# 2. System Architecture

```
                         CENTRAL SERVER  (Fedora 44)
  +-------------------------------------------------------------------+
  |  Tomcat 11                                                        |
  |                                                                   |
  |   /rest         JSON-RPC   ->  Kiss services  (human admin console)|
  |   /             static     ->  Kiss frontend screens               |
  |                                                                   |
  |   /api/v1/*     JSON       ->  AgentServlet   (machines only)      |
  |                                 Ed25519 request signatures         |
  |                                 no Kiss session, no cookies        |
  |                                                                   |
  |   +-----------------------------------------------------------+   |
  |   |  com.tuxdom.{auth, policy, enroll, audit, migrate}   |   |
  |   +-----------------------------------------------------------+   |
  |                              |                                     |
  |                         PostgreSQL 18                              |
  +-------------------------------------------------------------------+
                                 ^
                                 |  HTTPS + Ed25519-signed requests
                                 |  (check-in every 5 min; auth on demand)
                                 |
  +------------------------------+------------------------------------+
  |                    MANAGED COMPUTER  (Fedora 44)                   |
  |                                                                    |
  |   gdm / sshd / login / sudo / su                                   |
  |        |  dlopen                    |  dlopen                      |
  |        v                            v                              |
  |   pam_tuxdom.so        libnss_tuxdom.so.2             |
  |        |                            |                              |
  |        | /run/tuxdom/        | /run/tuxdom/          |
  |        |   pam.sock  (0600 root)    |   nss.sock  (0666)           |
  |        +--------------+-------------+                              |
  |                       v                                            |
  |            tuxdom-agent  (systemd, root)                    |
  |                       |                                            |
  |            /var/lib/tuxdom/                                 |
  |                machine.key      Ed25519 private key, 0600          |
  |                server.pem       pinned server certificate          |
  |                policy.json      signed effective policy            |
  |                cache.db         offline credential cache, 0600     |
  +--------------------------------------------------------------------+
```

**Two sockets, not one.** This is the single most important structural decision on the
client and it mirrors how SSSD is built. NSS lookups happen in *every* process on the
system, including unprivileged ones, so `nss.sock` is world-connectable and answers only
non-sensitive questions (name → uid/gid/gecos/home/shell, group membership). Authentication
and authorization happen only in root-owned PAM stacks, so `pam.sock` is mode 0600 and is
the only path that ever sees a password or returns an allow/deny decision. Merging them
would expose the authentication interface to every local user.

---

# 3. Identity Model

## 3.1 UID/GID allocation — decide once, never change

The server allocates a POSIX UID at user-creation time and a GID at group-creation time,
stores them in the database, and never reuses them. Every managed computer sees the same
number for the same person. Nothing is derived by hashing and nothing is assigned locally.

**Default base: 1,879,048,192**, range 10,000,000, configurable at `tuxdom init`
and immutable afterward.

That number looks arbitrary; it is not. It comes from systemd's own registry of the host
UID map (`/usr/share/doc/systemd/UIDS-GIDS.md`, verified on Fedora 44 / systemd 259):

```
0                       root
1 - 999                 system users
1000 - 60000            regular local users            (login.defs UID_MIN/UID_MAX)
60001 - 60513           systemd-homed
60578 - 60705           dynamic greeter users
61184 - 65519           systemd DynamicUser
65534                   nobody
65536 - 524287          unused  <- but Debian's /etc/subuid starts at 100000
524288 - 1879048191     container UID ranges           (Fedora SUB_UID_MIN = 524288)
1879048192 - 2147352575 unused  <- we live here, 268 million UIDs
2147352576 - 2147418111 systemd foreign UID range      <- do not run past 2147352575
```

Two candidate blocks exist, and only one is safe on both target distributions. Fedora 44
sets `SUB_UID_MIN = 524288`, which keeps `/etc/subuid` out of the `65536-524287` block —
but that is a Fedora-specific tightening. The shadow-utils **default**, which Debian and
Ubuntu use, is `SUB_UID_MIN = 100000`, landing squarely inside it. Choosing the low block
would work on Fedora and collide with rootless-container subordinate ranges the moment
Phase 6 ships the `.deb`.

The high block above the container range is the only large region with no claimant on
either distribution. Its ceiling is 2,147,352,575, not 2^31-1 — systemd reserves the
64K above it for foreign UIDs — so `posix_uid_base + posix_uid_range` is validated against
that ceiling at `init`.

**User private groups.** Each user gets a private group with the same name and its own
GID from the same range, matching the Fedora convention. Shared groups (Developers,
Accounting) get their own GIDs. This avoids inventing a shared "domain users" primary
group and keeps default home-directory permissions sane.

**Persisted in `system_setting`** as `posix_uid_base`, `posix_uid_range`,
`posix_gid_base`, `posix_gid_range`, written by `init` and never editable through the UI.
The agent refuses to apply a policy whose UID base differs from the one it enrolled with.

## 3.2 Home directories

`/home/<username>`, mode 0700, owned `uid:gid`, populated from `/etc/skel`. Created by the
**daemon**, not by the PAM module, so the privileged filesystem code lives in one audited
place. On Fedora the daemon sets the SELinux file-creation context via `libselinux`
(`setfscreatecon` with the `user_home_dir_t` context) rather than shelling out to
`restorecon`.

---

# 4. Client Design

## 4.1 Components

| Component | Installed as | Runs as | Links |
|---|---|---|---|
| `tuxdom-agent` | `/usr/sbin/tuxdom-agent` | root, systemd unit | libcurl, OpenSSL, jansson, libargon2, libselinux |
| `pam_tuxdom.so` | `/usr/lib64/security/` | root, inside PAM stacks | libpam only |
| `libnss_tuxdom.so.2` | `/usr/lib64/` | *every process* | **nothing** (libc only) |
| `tuxdom` | `/usr/bin/tuxdom` | admin, via sudo | jansson |

## 4.2 The NSS module is the most dangerous code in the project

It is `dlopen`'d into every process that calls `getpwnam()` — including setuid binaries,
early-boot processes, and `sudo` itself. Bugs here do not produce a failed login; they
produce an unbootable machine. Rules, enforced by review and by test:

- **No external library dependencies.** No OpenSSL, no libcurl, no jansson, no
  libargon2. Socket syscalls and libc string handling only. The wire format on `nss.sock`
  is a hand-rolled length-prefixed binary protocol with fixed opcodes precisely so this
  module needs no JSON parser.
- **Respect the caller-supplied buffer.** The NSS API hands you a buffer; you fill it and
  return `NSS_STATUS_TRYAGAIN` with `*errnop = ERANGE` when it is too small. Never
  `malloc` on behalf of the caller.
- **Never block indefinitely.** 300 ms connect timeout, 1 s read timeout, then
  `NSS_STATUS_UNAVAIL`. A hung NSS module hangs the machine.
- **Never fork, never install signal handlers, never `exit()`, never write to stdio.**
- **Set `SOCK_CLOEXEC` on every fd**; a leaked descriptor into a setuid child is a
  vulnerability.
- **`files` comes first in `nsswitch.conf`.** Root and all local accounts resolve from
  `/etc/passwd` before this module is ever consulted.
- Thread-safe and reentrant; assume no locking from the caller.

**Phase 0 spike — the alternative worth measuring.** systemd's `userdb` accepts user
records over a Varlink socket dropped into `/run/systemd/userdb/`, where the
`io.systemd.Multiplexer` picks it up. Implementing that interface in the daemon would
eliminate the custom NSS module entirely — no code of ours loaded into setuid processes at
all. That is a very large risk reduction for the project's single riskiest component.

Verified present on this Fedora 44 workstation:

```
/usr/lib64/libnss_systemd.so.2                      installed (systemd 259.8)
/etc/nsswitch.conf   passwd: files systemd          nss-systemd already in the path
/run/systemd/userdb/io.systemd.NameServiceSwitch -> io.systemd.Multiplexer
/run/systemd/userdb/io.systemd.Multiplexer           srw-rw-rw-  world-connectable
```

So the hook we would need is already wired into the default configuration — adopting it
would mean *removing* a line from `nsswitch.conf` rather than adding one.

The plan proceeds with a classic NSS module as primary, because it is independent of
systemd's Varlink API stability and ports to Debian unchanged. But Phase 0 includes a
timeboxed spike (2–3 days) to build the `userdb` path and compare. **Decision gate at the
end of Phase 0:** if the Varlink service satisfies `getent passwd`, `getent group`, `id`,
`sudo`, `ssh`, and `gdm` on Fedora 44, switch to it and keep the NSS module as the Debian
fallback in Phase 6.

## 4.3 PAM module

Implements `pam_sm_authenticate`, `pam_sm_acct_mgmt` (this is where **login authorization**
is enforced — the product plan's access rules), `pam_sm_setcred`,
`pam_sm_open_session` (triggers home-directory creation), and `pam_sm_close_session`.
`pam_sm_chauthtok` is a Version 2 concern.

Links `libpam` and nothing else. It forwards the username and authentication token to the
daemon over `pam.sock` and returns the daemon's verdict. All crypto, all network I/O, and
all caching live in the daemon.

## 4.4 Agent daemon

Single-threaded event loop plus a small worker pool. Responsibilities, bounded exactly as
the product plan §6.1 requires:

- Own the machine identity (`machine.key`, `server.pem`).
- Check in every 5 minutes (jittered): report status, fetch policy if the version changed,
  flush queued audit events.
- Serve `nss.sock` entirely from the cached policy — **no network round trip on any NSS
  lookup**. See §5.3.
- Serve `pam.sock`: online authentication when the server is reachable, offline cache
  verification when it is not.
- Create home directories.
- Maintain the offline cache.

Not a remote-execution framework. There is no command channel from server to agent in
Version 1; the agent polls, and the only server-originated directives are
`policy_changed`, `machine_disabled`, and `leave`.

---

# 5. Protocol

## 5.1 Why the agent API is not Kiss JSON-RPC

Kiss's console traffic is JSON-RPC over `/rest`, authenticated by a UUID session held in
the in-memory `UserCache`. That model is correct for a browser and wrong for a machine: it
is per-human, it does not survive a server restart, and it has no request-signing.

The agent API is therefore a **separate, self-registering servlet**
(`@WebServlet("/api/v1/*")` — the same mechanism Kiss's `SecurityHeadersFilter` and
`MCPServerBase` use, so it ships inside the WAR with no container configuration). It has
its own authentication, its own error format, and its own versioning. It shares the
service layer beneath, not the transport.

This also satisfies the product plan §13's `/api/v1/...` requirement literally.

## 5.2 Machine request authentication

Every request after enrollment carries:

```
X-SD-Machine:   <machine-id>
X-SD-Timestamp: <unix seconds>
X-SD-Nonce:     <16 random bytes, base64>
X-SD-Signature: <Ed25519 over the canonical string, base64>

canonical string = METHOD "\n" PATH "\n" TIMESTAMP "\n" NONCE "\n" SHA256(body)
```

Server verifies the signature against the machine's registered public key, rejects
timestamps outside ±60 s, and rejects a nonce seen within that window (bounded in-memory
cache, no database write on the hot path). Combined with TLS this gives replay resistance
and survives a TLS-terminating proxy.

## 5.3 The policy snapshot — the key simplification

The server sends each machine **the complete set of users and groups authorized on that
machine**, not a lookup interface. Every NSS query is then answered from local disk with
no network involved, and offline behavior becomes trivially correct because the offline
path and the online path read the same file.

```json
{
  "policyVersion": 184,
  "generatedAt": "2026-08-11T19:00:00Z",
  "organization": "Acme Manufacturing",
  "uidBase": 1879048192,
  "offlineCacheDays": 14,
  "users": [
    { "id": "u-8f21...", "name": "mary", "uid": 1879048201, "gid": 1879048201,
      "gecos": "Mary Chen", "home": "/home/mary", "shell": "/bin/bash",
      "enabled": true, "canLogin": true, "canSudo": false,
      "groups": ["mary", "accounting", "all-employees"] }
  ],
  "groups": [
    { "name": "accounting", "gid": 1879048310, "members": ["mary"] },
    { "name": "tuxdom-sudo", "gid": 1879048300, "members": ["bob"] }
  ],
  "signature": "<Ed25519 by the server signing key>"
}
```

The server computes the effective policy; the agent never evaluates access rules. This
keeps the client simple, makes every authorization decision auditable server-side, and is
the same discipline the product plan's Version 2 document later asks for explicitly.

The snapshot is **signed** with a server signing key (separate from the TLS key) so the
agent can detect tampering of `policy.json` at rest.

**Scale note.** This is right for the small-and-medium organizations the product targets
(hundreds to low thousands of users). It would need a delta protocol at tens of thousands.
That is a deliberate Version 1 boundary, recorded here so the tradeoff is not rediscovered
as a surprise.

## 5.4 Endpoints

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /api/v1/enroll` | enrollment code | Register machine, return machine id + pin cert |
| `POST /api/v1/checkin` | Ed25519 | Status up, policy version + directives down |
| `GET  /api/v1/policy` | Ed25519 | Full signed effective policy |
| `POST /api/v1/authenticate` | Ed25519 | `{username, password}` → allow/deny + user record |
| `POST /api/v1/authorize` | Ed25519 | `{username, service}` → allow/deny, no password |
| `POST /api/v1/audit` | Ed25519 | Batched audit events |
| `POST /api/v1/leave` | Ed25519 | Deregister this machine |

Version negotiation: the agent sends `X-SD-Agent-Version`; the server refuses versions
outside its declared compatibility window and says so in plain language (product plan §21).

---

# 6. Enrollment and TLS Trust

The product plan (§18) requires that TLS be automatic and that the administrator never
handle keys or certificates. For a public-DNS deployment that is ACME. For an internal-only
server — the common case — the enrollment code does double duty as the trust anchor.

```
Server:   admin clicks "Add Computer"  ->  7KR4-JM29-XT   (12 chars base32, single use)
                                            60 bits entropy, 15 min TTL, rate limited

Client:   sudo tuxdom join server.example.com
          Enrollment code: 7KR4-JM29-XT

  1. TLS connect, do not yet trust the certificate
  2. channel = SHA256(server certificate DER)
  3. send  HMAC-SHA256(code, channel || client_nonce || machine_pubkey)
  4. server verifies, replies HMAC-SHA256(code, channel || client_nonce || machine_id)
  5. client verifies the reply
  6. client pins the certificate to /var/lib/tuxdom/server.pem
```

Both sides prove knowledge of the code, and both bind that proof to the *actual*
certificate in use. A man-in-the-middle presents a different certificate, produces a
different `channel`, and fails the HMAC — with no PKI, no CA to manage, and no
click-through "do you trust this key?" prompt.

After enrollment the agent pins that certificate. Certificate rotation is an explicit,
audited server operation that pushes the new certificate through the signed policy channel
before the old one expires.

**Enrollment abuse controls:** codes are single-use, expire in 15 minutes, are rate-limited
per source IP, and generate audit events on both creation and use (product plan §12).

---

# 7. Sudo Enforcement

Do not rewrite `sudoers` when policy changes. Express the grant as **group membership** and
ship a static rule.

The client RPM installs, once, at package-install time:

```
# /etc/sudoers.d/50-tuxdom
%tuxdom-sudo ALL=(ALL:ALL) ALL
```

`tuxdom-sudo` is a synthetic group whose membership comes from the policy snapshot
via NSS. Granting Bob sudo on Developer Workstations means the server puts Bob in that
group in the policy for those machines. The file on disk never changes.

This removes an entire class of failure. There is no generated `sudoers` file to corrupt,
no `visudo -c` validation step in the hot path, no partial write, and no window where the
file is invalid. It also **fails closed**: if the agent is down, NSS returns no members,
the group is empty, and no central user gets sudo. Local `wheel` members are unaffected,
which is exactly the recovery path §9 requires.

---

# 8. PAM/NSS Configuration — the Lockout Problem

**Absolute rule: never hand-edit `/etc/pam.d/system-auth` or `/etc/nsswitch.conf`.**
Both files are generated on Fedora, and editing them directly is how machines become
unloginnable.

## 8.1 Fedora: authselect

`tuxdom join` performs:

```bash
authselect current                      # record the existing profile + features
authselect create-profile tuxdom --base-on <current> --symlink-meta
# insert our module lines into the custom profile's system-auth / password-auth
# append "tuxdom" to the passwd/group lines in the profile's nsswitch.conf
authselect select custom/tuxdom <previously enabled features> --backup=tuxdom-pre-join
```

Basing the new profile on whatever was already selected means an existing SSSD or custom
setup is preserved rather than clobbered. On a stock Fedora 44 workstation `authselect
current` reports profile `local` with features `with-silent-lastlog`, `with-mdns4`, and
`with-fingerprint`; those features must be carried across to the new selection or the
machine silently loses fingerprint login. `authselect` writes its own backup; `leave`
restores the recorded profile and features and removes ours.

**The `group:` line needs the merge action, not simple fallthrough.** Fedora 44 ships:

```
passwd:  files systemd
shadow:  files systemd
group:   files [SUCCESS=merge] systemd
```

and the target is:

```
passwd:  files systemd tuxdom
shadow:  files systemd tuxdom
group:   files [SUCCESS=merge] systemd [SUCCESS=merge] tuxdom
```

Without `[SUCCESS=merge]`, glibc stops at the first source that returns a group, so a
central user who is also in a local group would get one membership list or the other rather
than the union. Supplementary group membership is how the sudo grant in §7 is delivered, so
getting this wrong breaks sudo in a way that looks like a policy bug.

Representative stanza (exact control flags pinned in Phase 0 against the real stack):

```
auth     sufficient  pam_unix.so try_first_pass nullok
auth     sufficient  pam_tuxdom.so use_first_pass
auth     required    pam_deny.so

account  required    pam_unix.so
account  [default=bad success=ok user_unknown=ignore] pam_tuxdom.so

session  optional    pam_tuxdom.so
```

`pam_unix` runs first, so local accounts — including the emergency administrator — never
depend on our module to log in.

## 8.2 Debian (Phase 6)

Ship `/usr/share/pam-configs/tuxdom` and call `pam-auth-update --package`. Same
principle: use the distribution's supported, reversible mechanism.

## 8.3 SELinux

Fedora ships SELinux enforcing. Unconfined shells will work by accident; `sshd_t`,
`sudo_t`, `systemd_logind_t`, and `xdm_t` will not — they are denied from connecting to a
socket in `/run/tuxdom` by default. The client RPM ships a policy module:

```
client/selinux/tuxdom.te   tuxdom_t domain, tuxdom_var_run_t socket
client/selinux/tuxdom.fc   file contexts for /usr/sbin, /var/lib, /run
```

granting the `nsswitch_domain` attribute (which refpolicy already applies to every domain
that performs NSS lookups) permission to connect to `nss.sock`, and the specific
authenticating domains permission to connect to `pam.sock`.

Every login vector must be tested independently: console, `ssh`, `su`, `sudo`, `gdm`,
`cron`, and `systemd-run --user`. A policy gap shows up on exactly one of them.

---

# 9. Never Lock Out the Administrator

The product plan §26 makes this a requirement. Concretely:

1. **`join` refuses to proceed** unless a local (non-central) account exists that is a
   member of `wheel` and has a usable password or authorized SSH key. The error explains
   how to create one.
2. **`join` is transactional.** Every file it touches is backed up to
   `/var/lib/tuxdom/rollback/` first. Any failure triggers automatic rollback
   before the command returns non-zero.
3. **`pam_unix` precedes our module** in every stack, and `files` precedes ours in
   `nsswitch.conf`.
4. **Fail closed on authorization, fail safe on availability.** If the agent is dead, the
   PAM module returns `PAM_AUTHINFO_UNAVAIL` (not `PAM_SUCCESS`) and local accounts still
   work through `pam_unix`.
5. **`tuxdom leave` restores the recorded `authselect` profile**, removes our
   module lines, purges the cache, and notifies the server.
6. **A documented single-user-mode recovery procedure** ships in `docs/`:
   boot to `rescue.target`, `authselect select <original profile>`, reboot.
7. **The lockout canary test (§13.4) gates every client package release.** Not optional,
   not skippable.

---

# 10. Offline Login

When the agent authenticates a user online, it holds the plaintext password for that
instant. It computes its **own** Argon2id verifier locally and stores it in `cache.db`.
The server's hash is never transmitted.

Cached per (user, machine): username, uid/gid, home, shell, group list, `canLogin`,
`canSudo`, the Argon2id verifier, and `lastOnlineAuth`.

- Requires at least one prior successful **online** authentication on **that machine**.
- Expires `offlineCacheDays` (default 14) after `lastOnlineAuth`.
- On reconnect, the fresh policy snapshot replaces the cached record; a user who has been
  disabled or removed from the machine's policy has their cache entry purged immediately.
- `cache.db` is encrypted with a machine-local key in `/var/lib/tuxdom/`, mode 0600.

**Honest limitation, to be documented rather than glossed over:** a root-local key file
protects against a non-root local user reading the cache. It does not protect against
someone with the physical disk. Full-disk encryption is the real defense, and the
administrator guide must say so for laptops. TPM sealing is a Version 2 candidate.

The console shows which machines hold cached credentials (product plan §8).

---

# 11. Server Design

## 11.1 Repository layout

```
LinuxNetworkAdmin/
├── tuxdom-plan.md      product plan (V1)
├── tuxdom-v2-plan.md   product plan (V2)
├── IMPLEMENTATION-PLAN.md                               this document
├── AI/
│   ├── KnowledgeBase.md          byte-identical to canonical Kiss
│   └── ApplicationDetails.md     everything app-specific
├── server/                       the Kiss application
│   ├── bld, Tasks.java, libs/
│   ├── schema.sql
│   └── src/main/
│       ├── backend/
│       │   ├── KissInit.groovy
│       │   ├── application.ini           gitignored
│       │   ├── services/                 console JSON-RPC services
│       │   └── CronTasks/
│       ├── precompiled/com/tuxdom/
│       │   ├── api/          AgentServlet + per-endpoint handlers
│       │   ├── auth/         Argon2id, Ed25519 verification, nonce cache
│       │   ├── policy/       effective-policy builder + signer
│       │   ├── enroll/       code generation, HMAC handshake
│       │   ├── audit/        event recording + query
│       │   └── migrate/      SchemaMigrator + MigrationNNN (SvnHub pattern)
│       ├── frontend/screens/ Dashboard, Users, Groups, Computers,
│       │                     ComputerGroups, Access, Audit, Settings
│       └── core/             Kiss framework — keep synced with upstream
├── client/
│   ├── common/    wire protocol, config parsing, logging
│   ├── agent/     daemon
│   ├── pam/       pam_tuxdom.c
│   ├── nss/       nss_tuxdom.c        (no external deps — see §4.2)
│   ├── cli/       tuxdom join/leave/status/logs
│   ├── selinux/   tuxdom.te / .fc
│   └── Makefile
├── packaging/
│   ├── rpm/       tuxdom-server.spec, tuxdom-client.spec
│   └── deb/       Phase 6
├── tests/
│   ├── unit/      C unit tests, Java tests
│   ├── api/       agent API contract tests
│   └── integration/  libvirt VM harness
└── docs/          administrator guide (product plan §34)
```

**Phase 0 task:** confirm `./bld` runs correctly from `server/` rather than the repo root.
If it does not, move the Kiss tree back to the repo root and keep `client/` beside it. This
is a five-minute check that must happen before anything is built on top of the layout.

**Kiss upstream discipline** (from your `AI/ApplicationDetails.md` convention): keep
`server/src/main/frontend/kiss/`, `server/src/main/core/org/kissweb/`, `bld`, and
`AI/KnowledgeBase.md` byte-identical to canonical Kiss. Anything app-specific goes in
`AI/ApplicationDetails.md`. Generic improvements get upstreamed, not kept here.

## 11.2 Schema

Following the product plan §16, with the additions the implementation requires. Kiss
convention: `schema.sql` for a fresh install, `com.tuxdom.migrate.MigrationNNN`
classes for upgrades (the SvnHub `SchemaMigrator` pattern).

```
organization          id, name, created
system_setting        key, value                 -- uid base/range, policy version, TLS mode

sd_user               id, username, display_name, email, enabled, posix_uid, posix_gid,
                      shell, is_admin, created, modified, last_auth, expires
credential            user_id, algorithm, hash, updated       -- Argon2id
sd_group              id, name, description, posix_gid, enabled
user_group            user_id, group_id

computer              id, machine_id, hostname, display_name, os_name, os_version,
                      agent_version, enrolled, last_checkin, last_ip, enabled,
                      policy_version_applied, has_cached_credentials
machine_credential    computer_id, public_key, algorithm, created, revoked
computer_group        id, name, description
computer_group_member computer_group_id, computer_id

access_rule           id, permission, enabled, created, modified  -- LOGIN | DENY | SUDO
access_rule_subject   rule_id, subject_type, subject_id   -- USER | GROUP
access_rule_target    rule_id, target_type, target_id     -- COMPUTER | COMPUTER_GROUP

enrollment_code       code_hash, created_by, created, expires, used_at, used_by_computer
audit_event           id, ts, event_type, actor_type, actor_id, target_type, target_id,
                      computer_id, source_ip, result, detail_json
policy_snapshot       computer_id, version, generated, body_hash
```

Note `access_rule_subject`/`access_rule_target` collapse the product plan's four junction
tables into two with a discriminator. Fewer tables, same expressiveness, and the rule
evaluator reads as one query instead of four unions. Deliberately *not* generalized further
— the product plan §16 warns against an abstract permission framework, and the permission
vocabulary stays the fixed set `LOGIN | DENY | SUDO`.

**Rule evaluation order:** explicit `DENY` beats `LOGIN`. `SUDO` is independent and implies
nothing about login. Every evaluation that produces a denial writes an audit event.

## 11.3 Password storage

One `credential` table, **Argon2id**, used by both the agent authentication path and the
console login. Server side: BouncyCastle `Argon2BytesGenerator` (added to `Tasks.java`
`libs()`). Agent side: `libargon2` for the independent offline verifier.

This means overriding Kiss's default login service with one that verifies against
`credential` — the same customization SvnHub already does for `Register` and
`PasswordResetService`. The alternative, using Kiss's PBKDF2 `PasswordHash` for the console
and Argon2id for domain users, would leave two credential stores for the same people. One
store, one algorithm.

## 11.4 Console screens

Kiss frontend screens under `server/src/main/frontend/screens/`, navigation exactly as the
product plan §11 specifies: Dashboard, Users, Groups, Computers, Computer Groups, Access,
Audit, Settings. No screen for anything the product plan does not name.

The Access screen builds rules as sentences —
`Allow [Developers] to [Log in] to [Developer Workstations]` — and renders each saved rule
back as the same sentence. The Users and Computers screens each answer their one question
(product plan §11.2, §11.3).

---

# 12. Installation and Operations

## 12.1 Server

```bash
sudo dnf install tuxdom-server
sudo tuxdom init
```

`init` is a single Java entry point that: verifies or installs PostgreSQL; creates the
database, role, and a generated password written to `application.ini` (mode 0600);
runs `schema.sql`; generates the server signing key and the TLS key/certificate; picks the
UID/GID base; prompts for organization name and the first administrator; deploys the WAR;
enables and starts the Tomcat unit; opens the firewall port; and prints the console URL.

No configuration file editing, per product plan §3.1 and §35.

**TLS modes:** public DNS → ACME; internal → self-signed certificate generated at init and
distributed via the enrollment handshake in §6. `init` detects which is possible and says
which it chose.

## 12.2 Client

```bash
sudo dnf install tuxdom-client
sudo tuxdom join server.example.com
sudo tuxdom leave                    # clean, complete restoration
```

## 12.3 `tuxdom status`

Both packages provide it, output as shown in product plan §23. Every failure line states
what to do next — "The computer could not contact the central server. Offline login remains
available for previously authenticated users," never "PAM error 7."

## 12.4 Backup and restore

`tuxdom backup` produces a single file containing `pg_dump` output, the server
signing key, the TLS material, and `application.ini` — everything needed to rebuild the
server. `tuxdom restore <file>` reverses it. A `systemd` timer runs a nightly
backup by default, and the Dashboard shows backup age. The backup file contains private
keys, so it is written mode 0600 and the administrator guide says plainly that it must be
stored somewhere at least as protected as the server.

---

# 13. Testing

Login software gets tested harder than ordinary software, because its failure mode is "the
machine is unusable."

## 13.1 Unit

C: rule-free logic only — wire protocol encode/decode, config parsing, cache expiry,
Argon2id round-trip, and buffer handling in the NSS marshaling code. The NSS buffer code
gets a dedicated fuzz target; `ERANGE` handling is where NSS modules classically corrupt
memory.

Java: access-rule evaluation (including DENY precedence), effective-policy generation,
enrollment code lifecycle, Ed25519 signature verification, timestamp/nonce replay
rejection, UID allocation, Argon2id verification.

## 13.2 API contract

Every `/api/v1/` endpoint against: valid signature, wrong key, expired timestamp, replayed
nonce, revoked machine, disabled machine, disabled user, malformed body, oversized body,
and unknown agent version.

## 13.3 Integration

`podman` for the server (fast) and **libvirt VMs from Fedora 44 cloud images** for clients
— PAM, NSS, SELinux, and `gdm` need a real init and a real login stack. Each test starts
from a snapshot and reverts after.

Covered: server install, client install, join, console login, ssh login, su, sudo,
`gdm` login, home-directory creation, offline login, policy refresh, user disable
propagation, leave, server upgrade, restore.

## 13.4 The lockout canary — release gate

Runs on every client package build. Any failure blocks the release.

```
1. Fresh Fedora 44 VM, one local wheel account, SELinux enforcing
2. Install client, join
3. Reboot                     -> local account can still log in         MUST PASS
4. Central user logs in, home directory created                          MUST PASS
5. Stop the agent
6. Reboot                     -> local account can still log in         MUST PASS
7. sudo still works for the local wheel account                          MUST PASS
8. Corrupt policy.json, cache.db, machine.key in turn; reboot each time
                              -> local account can still log in         MUST PASS
9. tuxdom leave, reboot -> local login works, no residue          MUST PASS
```

## 13.5 Destructive

Per product plan §33: server removed while the client runs; database down; server
certificate changed; network cut mid-login; agent killed mid-authentication; corrupted
cache; user disabled during an active session; machine disabled; clock skewed ±1 hour;
interrupted upgrade; disk full.

Each case gets a row in the failure matrix (§14) before its test is written — expected
behavior first, then the test that proves it.

---

# 14. Failure Matrix

Product plan §25 requires expected behavior, security implication, administrator-visible
error, and recovery for each failure. This is the starting set; it is filled in fully
during Phase 0 and extended in Phase 6.

| Failure | Behavior | Security | Recovery |
|---|---|---|---|
| Server unreachable | Offline cache serves previously-authenticated users; NSS unaffected (cached policy) | Disabled users keep access until reconnect — bounded by `offlineCacheDays` | Automatic on reconnect |
| Agent dead | `PAM_AUTHINFO_UNAVAIL`; central users cannot log in; local accounts unaffected; sudo group empty | Fails closed | `systemctl restart tuxdom-agent` |
| Policy corrupt or signature invalid | Rejected; last known-good retained; loud audit event | No downgrade to an attacker-supplied policy | Auto-refetch at next check-in |
| Machine revoked | Check-in returns 403; agent purges cache and stops serving central users | Immediate central cutoff | Re-enroll |
| Clock skew > 60 s | Signed requests rejected; `status` names clock skew explicitly | Replay window preserved | Enable NTP; `status` says so |
| Cache corrupt | Detected by checksum, purged; online auth still works | No stale grants survive | Automatic |
| Database down | API returns 503; agents keep serving cached policy | No decision made without data | Restart PostgreSQL |
| Interrupted `join` | Automatic rollback from `/var/lib/tuxdom/rollback/` | Machine never left half-configured | Automatic; re-run `join` |
| Interrupted server upgrade | Migration is transactional; pre-upgrade backup retained | — | `tuxdom restore` |
| User disabled while laptop offline | Access persists until reconnect or cache expiry | **In scope and accepted**; documented in the threat model | Reconnect purges |

---

# 15. Threat Model

The product plan §27 requires a written threat model **before** substantial authentication
code. It is a Phase 0 deliverable — `docs/threat-model.md` — not a retrospective document.

**In scope for Version 1:** network interception (TLS + signed requests); replay (timestamp
+ nonce); stolen enrollment codes (single-use, short TTL, rate-limited, audited); machine
impersonation (per-machine Ed25519 keys, individually revocable); brute force (server-side
rate limiting and lockout); stolen password (Argon2id, central disable); database theft
(Argon2id at rest, no plaintext secrets); malicious ordinary local users (`pam.sock` is
root-only); former employees (central disable propagates within one check-in interval).

**Explicitly out of scope for Version 1, and stated as such:** a compromised client machine
with root (root on the machine can read the cache and subvert PAM — no client-side
mitigation is meaningful); physical disk theft absent full-disk encryption; a compromised
server (it is the root of trust by construction); a compromised administrator account
(Version 2's MFA is the answer); malicious insider with database write access.

Naming what Version 1 does *not* defend against is as important as naming what it does.

---

# 16. Phases

Each phase ends in a demonstration, not a code review. Phase N+1 does not start until
phase N's exit criterion is met on a clean machine.

## Phase 0 — Vertical Slice (highest risk, do it first)

Product plan §38 is right: build the thinnest possible end-to-end path before anything else.
Almost every unknown in this project lives in Phase 0.

**Decisions to close first:** UID base confirmed; `./bld`-from-`server/` verified;
`docs/threat-model.md` written; failure matrix (§14) filled in.

**Build:** minimal Kiss app with `sd_user`, `credential`, `computer`,
`machine_credential`, `enrollment_code`, `system_setting`, `audit_event`; `AgentServlet`
with `/enroll`, `/policy`, `/authenticate`, `/checkin`; C daemon with enrollment,
check-in, and policy cache; NSS module (passwd + group); PAM module (auth + acct +
session); `tuxdom join|leave|status`; `authselect` custom-profile integration;
SELinux policy module; the §4.2 `userdb` spike and its decision gate.

No UI beyond what is needed to create one user and one enrollment code.

**Exit:** a fresh Fedora 44 VM with no local account for `mary` lets Mary log in with
server-defined credentials over both console and ssh; her home directory is created;
disabling her on the server denies the next login; `leave` restores the machine; the
lockout canary (§13.4) passes.

## Phase 1 — Identity Core

Users, groups, memberships, console administrator authentication, audit trail, and the
first real Kiss screens (Dashboard, Users, Groups, Audit). Schema migration framework in
place.

**Exit:** users and groups are administered entirely through the browser.

## Phase 2 — Machine Enrollment

Computer records and computer screens, enrollment-code UI, machine status and health,
online/offline display, `leave` from the server side, machine revocation.

**Exit:** a newly installed computer joins with one command and appears in the console
automatically.

## Phase 3 — Central Login Authorization

Computer groups, access rules, the Access screen with sentence-shaped rule building,
server-side effective-policy computation, DENY precedence, and the human-readable
explanation of each rule.

**Exit:** Accounting users can log into Accounting computers and are denied on Developer
computers.

## Phase 4 — Offline Login

Encrypted credential cache, Argon2id local verifier, cache expiry, reconnect
synchronization, cache purge on disable, and the console indicator showing which machines
hold cached credentials.

**Exit:** a previously authenticated laptop user logs in fully disconnected; reconnecting
after a central disable revokes access.

## Phase 5 — Central Sudo Rights

`SUDO` permission in the rule model, the `tuxdom-sudo` synthetic group, the static
`sudoers.d` drop-in, and sudo audit events.

**Exit:** adding Bob to Linux Administrators grants him sudo with no local configuration
change.

## Phase 6 — Operational Hardening

Backup, restore, upgrade with transactional migrations, `status` diagnostics, health
checks, structured logging and `tuxdom logs`, rate limiting, the full destructive
test suite, **Debian/Ubuntu packaging and `pam-auth-update` integration**, and the
administrator guide (product plan §34).

**Exit:** a non-developer can install, operate, back up, upgrade, diagnose, and restore the
product from the documentation alone.

## Phase 7 — Release  ✅

Run the 19-step acceptance demonstration in product plan §28 Phase 7, end to end, on clean
machines, with a stopwatch on the usability requirements in §35. Fix what the demonstration
exposes. Ship.

**Done.** `tests/acceptance/` runs all nineteen steps on four freshly provisioned virtual
machines — a Fedora server and three computers, one of them Debian so the demonstration
shows both supported distributions behaving identically. **48 checks, 0 failures, twice in
a row from clean machines.** Every administrative action goes through the console's API
over HTTPS, because §35 requires that administration need no shell access to the server and
a demonstration that used `psql` would not be demonstrating that; every login is a real PAM
login on a managed computer.

Measured against §35: a user is created in 1s, a computer joins in 1s (44–131s including
installing the package), disabling a user is one call, and server installation is two
commands with nothing edited by hand. The demonstration exposed no product defect — all
five problems found were in the harness, and are listed in `tests/acceptance/README.md`
because each one first looked like a product bug.

---

# 17. Ranked Risks

1. **The NSS module** — highest severity, highest likelihood. Mitigated by the §4.2 rules,
   the fuzz target, `files`-first ordering, and the `userdb` alternative held in reserve.
2. **Lockout during join or upgrade** — catastrophic and recoverable only in person.
   Mitigated by `authselect`-only configuration, transactional join with rollback,
   `pam_unix` ordering, and the canary gate.
3. **SELinux gaps that appear on one login vector** — likely, and easy to miss. Mitigated
   by testing all seven vectors separately in every integration run.
4. **UID range regret** — cheap now, extremely expensive after deployment. Mitigated by
   deciding in Phase 0, storing in the database, and refusing to change it.
5. **Scope creep toward configuration management** — the product plan warns about this
   repeatedly. Every proposed feature gets §39's three questions before it gets a branch.
6. **Kiss upstream drift** — the framework tree must stay byte-identical to canonical Kiss;
   audit before each merge, as `AI/ApplicationDetails.md` already requires.

---

# 18. What This Plan Deliberately Does Not Build

Restating the product plan's exclusions so they survive contact with implementation
pressure: no LDAP, no Kerberos, no AD compatibility, no Group Policy, no multiple servers,
no replication, no remote command execution, no arbitrary scripts, no configuration
language, no MDM, no patch management, no secrets vault, no support for distributions
beyond the two named.

Version 2 items — MFA, passkeys, OIDC SSO, SSH key management, policy engine, software
policy, inventory, agent auto-update — are out of scope here. The architecture
accommodates them (the `credential` table carries an algorithm column, the policy snapshot
is versioned and extensible, the permission vocabulary is a closed enum that can gain
members) without building any of them now.

---

# 19. First Week

1. Confirm the UID base and the `server/`-subdirectory `bld` question (§11.1).
2. Create the repo skeleton; copy canonical Kiss into `server/`; get `./bld` producing a
   running empty app against a `tuxdom` PostgreSQL database.
3. Write `docs/threat-model.md` and fill in the §14 failure matrix. Both before
   authentication code, per product plan §27.
4. Stand up the libvirt Fedora 44 snapshot harness — every subsequent phase depends on
   being able to destroy and rebuild a client machine in under a minute.
5. Write `nss_tuxdom.c` against a stub daemon that serves one hardcoded user, and get
   `getent passwd mary` working. That single result retires the largest unknown in the
   project.
