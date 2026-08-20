# Version 2 security review

Phase 10's last item. This is the record of an actual pass over the Version 2
surface, including what it found. A review that finds nothing is usually a
review that did not look.

---

## Finding 1 — mutating console methods did not check the caller's role (FIXED)

**Severity: high.** Fifteen service methods that change state performed no
authorization check at all.

Console access already requires an administrator account, so this was not
reachable by an ordinary user. But Version 2 §29–30 introduced *roles* — User
Administrator, Computer Administrator, Auditor — precisely so that an
administrator's reach can be limited. Those roles were enforced by the methods
written during Phase 9a and by nothing written before it.

Found by enumerating every service method and checking mechanically whether its
body mentions `AdminRoles`:

```
Groups.groovy          create, update, delete, setMembership
Computers.groovy       update, setEnabled, remove, revokeEnrollmentCode,
                       createEnrollmentCode
ComputerGroups.groovy  create, update, delete, setMembership
Access.groovy          create, setEnabled, delete
Mfa.groovy             resetForUser
```

**The worst of them was `Mfa.resetForUser`.** It takes a user id from the
request and removes that user's second factor. Any administrator — including an
Auditor, whose entire capability is `VIEW` — could have stripped a System
Administrator's MFA, after which only their password stood in the way. It now
requires `RESET_AUTH`, the capability that exists for precisely this.

`createEnrollmentCode` was the other one worth naming: an enrollment code is how
a new computer joins the organization.

Confirmed by experiment, not by reading: an administrator holding **no roles at
all** created a group successfully.

```
before:  {"groupId":318,"_Success":true}
after:   {"_Success":false,"_ErrorMessage":"Your administrator role does not
          allow that.  This needs the User Administrator or System Administrator role."}
```

An Auditor — whose entire capability set is `VIEW` — could have created groups,
disabled computers, and deleted access rules. Fixed by adding the appropriate
`AdminRoles.require` to each, verified against both a roleless account (refused)
and a System Administrator (unaffected).

**The lesson worth keeping:** authorization added to a system that already exists
is applied to the methods you are thinking about at the time. The check that
found this took ten lines of script, and it is now
`tests/unit/authorization-test.sh`, run with every regression — because the next
person to add a service method will forget in exactly the same way. Its list of
deliberate exceptions names each one and why, so that adding an exception is a
visible act rather than a silent one.

Seventeen methods in total. Two rounds: the first pass found fifteen, and
turning that pass into a test immediately found two more that the pass itself
had missed.

---

## Finding 2 — an alert that could never be cleared (FIXED)

**Severity: low, but corrosive.** `APPROACHING_UNSUPPORTED` was set equal to
`MINIMUM_SUPPORTED`, so every agent in existence matched and the dashboard
permanently reported "44 computers are running an agent approaching the end of
support" about a fleet that was entirely current.

§34 forbids constant informational notifications for a reason that is a security
reason: an alert that is always on trains people to ignore the alert beside it.
Fixed by setting the threshold below the minimum — with one supported version,
nothing is approaching the end of its support, and the honest answer is silence.

---

## What was checked and found sound

**Secrets are not recoverable.** API tokens, OIDC client secrets, and passwords
are stored as hashes; the plaintext exists only in the response that creates
them. The service-account and SSO tests both search every listing and the audit
log for the secret they were just issued and require zero hits — a check that
runs on every regression rather than a claim in a document.

**Every database call is parameterised.** No string concatenation of user input
into SQL anywhere in the Version 2 code. The one place a caller-supplied value
reaches a filename — the agent release directory — refuses anything containing
a path separator or `..` rather than resolving it.

**The agent never trusts the server blindly.** Policy documents are Ed25519
verified before anything in them is read; agent packages are checked against a
SHA-256 that arrives inside that signed document; and the never-remove package
list is enforced on the machine as well as on the server, so a compromised or
simply wrong server cannot make a computer remove its own SSH daemon.

**The OIDC surface refuses the dangerous options.** Authorization code with
mandatory PKCE only; no implicit flow, no password grant, no wildcard redirect
URIs, and an unregistered redirect is refused on the server's own page rather
than redirected to. Codes are single-use, enforced by deletion before
validation.

**SELinux confinement is real and minimal.** Every grant in the agent's policy
module traces to an observed denial, and the two broad ones — executing
`bin_t`, and `system { start }` on `init_t` — are documented with what they cost.
The agent runs package transactions as separate transient units, so nothing in
the policy has to describe what a package manager does.

**Service accounts cannot log in anywhere**, by not existing in the user
population rather than by a flag some code path might forget.

---

## Accepted risks, stated plainly

**The agent can ask systemd to start a unit.** This is the privilege that makes
software policy and agent upgrades possible, and no arrangement of helper
binaries removes it — they relocate it. An attacker who fully controls the
server can run code on managed computers. That is inherent to central
management, and the mitigations are that the server authenticates every agent
request, agents verify signatures, and the never-remove list is enforced
locally.

**The alert digest sends unauthenticated SMTP to a relay.** Deliberate (§35:
"do not build a complex notification framework"); documented as requiring a
local relay. Alert contents are counts, not secrets.

**`iat`/`exp` on id_tokens depend on server clock.** No mitigation beyond the
existing requirement that managed computers keep time — already a hard
requirement, since a computer whose clock drifts a minute cannot authenticate at
all.

---

## Second pass — the three items above, resolved

All three were pursued and all three were real. Each is now covered by
`tests/api/hardening-test.sh`, which asserts the *measured* behaviour rather
than the presence of the code.

### Finding 3 — password guessing was unlimited (FIXED)

**Severity: critical.** Measured before the fix: **twelve password guesses per
second against the administrator account**, with no delay, no lockout, and the
account still usable afterwards. That is the account that controls every
computer in the organization.

What makes this worth recording is *why* it was absent. A perfectly good
`RateLimiter` had existed since Version 1, was used on the agent enrollment
path, and even had a `consoleKey(ip, username)` helper written for exactly this
purpose — which nothing anywhere called. The protection was not decided against;
it was never wired up, and nothing failed as a result, so nothing said so.

Measured after: **6–7 passwords actually checked in 30 seconds** of continuous
guessing, escalating toward a five-minute ceiling.

The key is `(address, username)` rather than either alone. Keyed only by
username, an attacker could lock any administrator out on purpose by guessing
badly — turning the protection into the attack. The test asserts that guessing
at one account does not slow another, and that the real administrator can still
sign in while an attack against a different name is running.

The same limiter now covers the single sign-on login form (more exposed than the
console — reachable by anyone holding a client id), the token endpoint's client
secret, and the public API's bearer token.

### Finding 4 — authorization codes and access tokens were stored in plain text (FIXED)

**Severity: high.** A row in `oidc_code` is a bearer credential. Anyone who
could read the table — from a backup, a replica, or a query run for an unrelated
reason — could complete somebody else's sign-in or call the API as them.

The inconsistency is the tell: API credentials were hashed from the first line
written, and these were not. The newer code was the weaker, which is the usual
direction when a pattern is established in one place and not carried across.

Both are now stored as SHA-256 and looked up by hash. Demonstrated with a live
token: the code the browser carries appears **zero times** in the database, and
so does the access token.

### Finding 5 — nothing deleted expired codes or tokens (FIXED)

An authorization code lives sixty seconds and was deleted when used — but one
that was never exchanged stayed forever, and an access token was removed only if
somebody happened to present it after expiry. The table grew without bound, and
every row was a credential whose only protection was a timestamp check somewhere
else. Expiry that depends on the reader remembering to check is one missing
check away from not existing. Expired rows are now swept, at most once a minute.

### Finding 6 — a session outlived the account (FIXED)

**Severity: critical, and the one most likely to matter in an ordinary
organization.**

`SessionGuard` already ran on every authenticated request and already refused
*revoked sessions*. It did not ask whether the account behind the session still
existed or was still enabled. Measured: an administrator account was disabled
and then **deleted**, and its existing console session went on working against
every service with full rights.

That is precisely the situation the disable button exists for. Somebody leaves,
their account is disabled, everyone believes the matter is closed — and they
keep control of every computer in the organization until the server happens to
restart.

The session lives in the framework's in-memory cache, so nothing in the database
can invalidate it on its own; the check has to be on the request path. It is now
in `SessionGuard`, beside the revocation check, for the reason that class's own
comment already gave: a check every service has to remember is one a new service
will forget.

### Authorization had no floor

Console sign-in required an administrator account. That looked like a policy
choice and was in fact load bearing: **50 of the 102 service methods carry no
role check at all**, because "holds a session" implied "is an administrator" and
a check would have been redundant. Among them are the ones that list every user,
every group, every computer, every access rule, and the audit log.

This mattered because the requirement also made the self-service portal
unreachable by the people it was built for — section 9.2 has employees
registering their own SSH keys precisely so an administrator is not in the loop,
and the only door required being one. The obvious repair, dropping the
requirement and adding role checks to the fifty, gets the default backwards: a
method whose author forgets is silently reachable by every employee, and nothing
about the omission looks wrong.

So the default is now refusal. `com.tuxdom.auth.ServiceAccess` runs on the
request path and refuses a non-administrator any method outside an explicit
self-service list — one that only contains methods acting on the caller's own
account. A new administrative service is protected the moment it exists; a new
self-service method is a line in a diff a reviewer can see.

It runs through a new generic Kiss hook, `RequestAuthorizer`, for the reason
`SessionGuard` already gives for living where it does: a check every service has
to remember is a check a new service will forget.

Two gates had to come out, and the second was the one that would have been found
in production rather than in a test. `Login.checkLogin` — which Kiss re-runs
every couple of minutes — carried its own copy of the administrators-only rule,
so an employee would have signed in successfully, used the portal, and been
signed out a few minutes later with nothing in the log to explain it.
`tests/api/portal-access-test.sh` therefore waits out that window deliberately;
it is the slowest check in the suite and the only one that could have caught it.

Console sign-ins were also all audited as `ADMIN`, true only while nobody else
could sign in. They now record who the person actually is.

**What the floor does not decide.** It separates administrators from employees;
it says nothing about which *kind* of administrator. Those same 50 methods are
still reachable by any administrator regardless of role, so each was checked for
whether it discloses anything a lesser role should not have. **None of them
returns a secret** — the matches for "secret", "token", "key" and "code" are all
map keys, setting *names*, role codes, or message strings. `Settings.list` shows
the path of the policy signing key and says in its own note that the contents are
not shown, which is correct.

One was worth a decision rather than an accident. `Computers.listEnrollmentCodes`
had no check at all while `createEnrollmentCode` and `revokeEnrollmentCode` both
required `MANAGE_COMPUTERS`. It now requires `VIEW` — deliberately the weaker
one. An outstanding enrollment code is a pending grant of membership, and
noticing that three are unclaimed, and who created them, is exactly an auditor's
job; requiring `MANAGE_COMPUTERS` to *read* the list would mean the one role
whose purpose is looking could not see them, while the role that can quietly
create more would be the only one that could. Reading it discloses no credential:
the plaintext exists only in the response to `createEnrollmentCode`, and the
database holds a hash.

### Single sign-on asked for no second factor at all

`Login.groovy` carries a comment explaining why the console refuses a
password-only sign-in for an account that has enrolled a factor: "if this path
let a password-only sign-in through for an account with a second factor, it
would be the bypass, and nothing about it would look wrong."

The OpenID Connect authorization endpoint was that bypass. It contained no
reference to MFA of any kind. An account with an authenticator enrolled — one
whose owner believes it is protected — could be signed in there with the
password alone and handed a token for an application.

Two things made it worse than the description suggests. The console is reached
from the office; the single sign-on form is reachable by anyone who knows a
client id, which in many deployments means the open internet — so the weaker
door was also the more exposed one. And it was silent: the person's
authenticator kept working at the console, so nothing in their experience
suggested it could be skipped elsewhere.

The endpoint now runs the same two-stage flow the console does, reusing
`MfaChallenge` so the second stage carries a server-side token rather than the
password. The CSRF check applies to *both* stages — exempting the second
"because the password was already proved" would make the finish line forgeable,
needing only that the victim had started a sign-in.

Found while building section 4's remaining policy choices, which is the honest
account: "require a second factor for remote application login" cannot be
implemented without noticing that remote application login never asked.

### Who a second factor is required of

Section 4 asks for four choices — everyone, administrators, remote application
login, selected groups. Only the first two existed. The other two are now built:
a `mfa_required_group` table (a table, not a comma-separated setting, so a
deleted group cannot leave a number behind that reads as policy and matches
nothing), and an `mfa_require_sso` switch.

`Mfa.status` now answers *for the caller* rather than returning the setting for
the reader to interpret. The portal previously compared the requirement string
against `OPTIONAL` itself, which was correct while the policy was one setting
and would have silently told somebody in a selected group that a factor was
optional right up until it was demanded.

### Login CSRF at the single sign-on endpoint

The previous review listed "the OIDC login form has no CSRF token" as something
worth a deliberate look, and reasoned that a login form has no authenticated
state to abuse. That reasoning was the mistake. Looking properly found a hole
larger than the one described.

`authorize` read credentials with `getParameter`, which merges the query string
with the form body. The endpoint therefore could not distinguish a submitted
form from a URL, and a plain **GET** carrying `username` and `password` completed
a sign-in — no form, no POST, no JavaScript. An `<img src="…/oidc/authorize?…
&username=attacker&password=…">` in an email or a forum post signed the reader
in as the attacker.

The reason "no authenticated state to abuse" is the wrong test: login CSRF runs
backwards to ordinary session theft. The attacker does not take the victim's
account, they push the victim into *theirs* and leave them working in it. The
address bar is right, the application is real, the session is genuine — and
every invoice uploaded and every number typed lands in an account the attacker
opens later. There is no moment at which anything looks wrong.

Three things changed:

- **Credentials are accepted on POST only**, checked on the request method
  rather than on where the parameter was found.
- **A double-submit token.** Serving the form sets `tux_oidc_csrf` — HttpOnly, so
  no script can read it; `SameSite=Strict`, so it is not sent cross-site at all;
  `Secure` when the issuer is https — and embeds the same value as a hidden
  field. The POST must present both, compared with `ConstantTime`.
- **A rejected forgery is audited**, saying plainly that a POST arrived without a
  valid form token. An administrator being targeted can see it happening; the
  message distinguishes that from somebody who left a tab open.

`tests/api/sso-csrf-test.sh` fires all three attack shapes with *valid*
credentials — a test using wrong ones would pass whether or not the hole existed
— and requires the real two-step browser flow to still issue a code.

The console is not exposed the same way: `/rest` takes JSON-RPC over POST and
answers 405 to a GET, and a cross-site JSON POST is blocked by CORS.

---

## What a follow-up review should look at next

1. **Rate limiting is per-server and in memory.** Two servers behind a load
   balancer each allow their own budget, and a restart clears it. Adequate here;
   worth revisiting if this is ever deployed as a pair.
2. **`oidc_code` still holds two kinds of thing** — codes and access tokens —
   distinguished by what was hashed into them. It works and is swept, but a
   separate table would make the two lifetimes obvious rather than implied.
