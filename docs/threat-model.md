# Tuxdom — Threat Model (Version 1)

The product plan (§27) requires this document to exist **before** substantial
authentication code, and to state plainly which threats Version 1 defends against and
which it does not. A threat model that only lists wins is marketing; the second list is
the one that matters when someone is deciding whether to deploy this.

Scope: Version 1 as built — central users and groups, machine enrollment, login
authorization, offline login, and central sudo. Version 2 features (MFA, passkeys, OIDC,
SSH key management, policy engine) are out of scope here.

---

## 1. What the system is protecting

| Asset | Where it lives | Consequence if lost |
|---|---|---|
| User passwords | `credential` table, Argon2id | Impersonation of any employee |
| Policy signing key | Server, `policy-signing.key`, 0600 | Forged policy → arbitrary accounts and sudo on every computer |
| Machine private keys | Each client, `machine.key`, 0600 | Impersonation of one computer |
| TLS private key | Server | Interception; enrollment MITM |
| Enrollment codes | Hashed in `enrollment_code` | Unauthorized computer joins the organization |
| Offline credential cache | Each client, `cache.db`, 0600 | Offline brute-force against one machine's recent users |
| Audit trail | `audit_event` | Loss of forensic record |

The policy signing key is the highest-value secret in the system. It is the one thing
that, alone, grants root on every managed computer.

---

## 2. Threats Version 1 defends against

### Network interception
TLS for all traffic, plus an Ed25519 signature over method, path, timestamp, nonce, and
body digest (§5.2). The signature is independent of TLS, so it survives a
TLS-terminating reverse proxy and a stolen TLS session cannot be turned into the ability
to speak as a machine.

**Verified:** `tests/api/agent-api-test.sh` — unsigned request rejected, tampered body
rejected.

### Replay
Timestamps outside ±60 s are rejected, and nonces inside that window are remembered in a
bounded in-memory cache. Nonces are recorded only *after* the signature verifies, so
forged requests cannot flood the cache.

**Verified:** replayed request refused; stale timestamp refused with an actionable
message naming clock skew.

### Enrollment interception (man in the middle)
The enrollment code is used as an HMAC key over the SHA-256 of the certificate the client
was actually served. The server independently computes the digest of its own certificate
and compares (`ServerIdentity`). An attacker terminating TLS presents a different
certificate, produces a different digest, and cannot forge the tag without the code.

This is the mechanism that removes both the PKI and the "do you trust this key?" prompt.
It fails closed: with no `TlsCertificateFile` configured, enrollment is refused unless
`AllowInsecureEnrollment` is explicitly set, which is development-only.

**Verified:** the handshake is exercised end to end; both tags are checked by an
independent implementation.

### Stolen or guessed enrollment codes
Single-use, 15-minute expiry, ~59 bits of entropy, stored only as a SHA-256 hash, and
every creation and use is audited. A stolen database yields no usable codes.

**Verified:** reuse of a spent code is refused.

### Machine impersonation
Each computer has its own Ed25519 key pair, generated locally; the private half never
leaves the machine. Revoking one machine does not affect any other.

**Verified:** a revoked machine is refused.

### Stolen password
Argon2id (64 MiB, t=3, p=4) with per-password salt. Disabling a user takes effect on the
next online authentication anywhere in the organization.

**Verified:** disabled user cannot authenticate and disappears from the effective policy.

### Database theft
No plaintext secrets. Passwords are Argon2id. Enrollment codes are hashed. Machine
records hold only public keys.

### Malicious local user on a managed computer
The authentication interface is on a 0600 root-only socket. The world-readable socket
answers only identity lookups whose answers are equivalent to `/etc/passwd` contents —
and the shadow entries it serves carry `*`, never a hash, because no client ever holds
one. The daemon additionally refuses authentication opcodes arriving on the unprivileged
socket, so a future permissions mistake cannot silently expose it.

**Verified:** a non-root caller cannot reach `pam.sock` at all.

### Forged policy on a managed computer
Every policy snapshot is Ed25519-signed by the server and verified before parsing. Someone
who can write `/var/lib/tuxdom/policy.json` cannot grant themselves an account or
sudo.

**Verified:** the signature is checked against the key delivered at enrollment; a
corrupted policy file leaves the machine loginnable by local accounts.

### Denial of service against login
`files` precedes our NSS source and `pam_unix` precedes our PAM module, `pam_localuser`
short-circuits account management for anyone in `/etc/passwd`, and every socket operation
has a hard timeout. A dead, hung, or malicious agent cannot prevent a local account from
logging in.

**Verified:** the lockout canary — local administrator logs in and retains sudo with the
agent stopped, with a corrupted policy, with a corrupted machine key, and with all agent
state deleted.

### Former employees
Central disable propagates to new online logins immediately and to offline logins on the
affected computer at its next reconnect, bounded by `offlineCacheDays` (default 14).

---

## 3. Threats Version 1 does NOT defend against

Naming these is as important as the list above.

### Root on a managed computer
**Not defended, and not defensible.** Root can read the offline cache, replace the PAM
module, patch the agent, or simply read memory. No client-side mitigation is meaningful
against an attacker who already owns the machine. What *is* contained: that root learns
nothing about other computers' machine keys, and cannot forge policy for any machine
(the signing key is server-side only).

### Physical theft of a laptop's disk
**Partially defended.** The offline cache is 0600 and holds Argon2id verifiers, not
passwords — so it resists casual reading and makes offline cracking expensive. It does
**not** resist an attacker who removes the disk and has time. **Full-disk encryption is
the real defense and the administrator guide must say so for laptops.** TPM sealing is a
Version 2 candidate.

### A disabled user's laptop that never reconnects
**Accepted, bounded.** Someone disabled centrally can keep logging into a laptop that
stays offline until the cache expires. Shortening `offlineCacheDays` narrows the window at
the cost of stranding legitimate travelers. This is inherent to offline login, not a
defect, and it is why the console shows which machines hold cached credentials.

### Server compromise
**Not defended.** The server is the root of trust by construction: it holds the policy
signing key, every password hash, and the authority to enroll machines. Compromise is
total. Mitigations are operational — restrict access, keep backups offline, monitor the
audit log — not architectural.

### Compromised administrator account
**Not defended in Version 1.** An administrator can create users, grant sudo everywhere,
and enroll machines. A single stolen console password is enough. **Version 2's MFA
requirement for administrators is the answer**, and until then an administrator password
should be treated as equivalent to root on every managed computer.

### Malicious insider with database write access
**Not defended.** Direct SQL can grant anything. Database access must be limited to the
server's own role.

### Denial of service against the server
**Partially defended.** Password and enrollment paths carry a growing backoff (see
below). There is no global request throttle, so a determined flood can still load the
server. The failure mode is safe: agents keep serving cached policy and offline logins
continue.

### Brute force against passwords
**Defended.** Argon2id makes offline cracking expensive, failed authentications are
audited, and repeated failures now carry an exponential backoff (`RateLimiter`).

The backoff is scoped per **(computer, username)**, not per username. A global
per-username lockout would hand anyone who can reach the API a denial of service against
a colleague: fail their password five times and they cannot sign in anywhere. Scoping to
the computer means an attacker can only lock an account out of the machine they are
already sitting at.

Three free attempts, then a doubling delay to a five-minute ceiling, cleared on success.
Signature-authenticated endpoints — check-in, policy, audit — are deliberately **not**
limited: they carry no guessable secret, and throttling them would let a bad actor cut a
machine off from its policy, turning a nuisance into an outage. Enrollment is limited
separately by source address, being the only endpoint reachable without a machine
identity. Throttling is audited as `LOGIN_THROTTLED`, distinct from a wrong password.

### Traffic analysis, side channels, malicious hardware, supply chain
**Out of scope.**

---

## 4. Trust boundaries

```
   Administrator's browser
            |  TLS + Kiss session (human)
            v
   +--------------------------+
   |      Central server      |   <-- root of trust; total compromise if breached
   |  policy signing key      |
   |  password hashes         |
   +--------------------------+
            |  TLS + Ed25519 per-request signature (machine)
            v
   +--------------------------+
   |   Managed computer       |
   |                          |
   |  root ..................... trusted; can subvert everything locally
   |    tuxdom-agent   |
   |      | pam.sock 0600 ...... root only: passwords, decisions
   |      | nss.sock  0666 ...... every local user: identity only, no hashes
   |  local user .............. untrusted
   +--------------------------+
```

The boundary that carries the most weight is the one between the two sockets. It is the
reason the agent has two listeners rather than one.

---

## 5. Residual risk summary

The single largest residual risk is the **policy signing key**, because it converts server
compromise into root on every managed computer with no additional step. Version 1 accepts
this; a future version could reduce it by requiring policy to be countersigned or by
narrowing what a policy can assert.

The second is the **compromised administrator account**, which Version 2's MFA closes.

The third is **offline cache persistence after a central disable**, which is bounded by
configuration and visible in the console, but is real and should be explained to
administrators rather than buried.
