# Kerberos — Implementation Plan

Central authentication for everything that is not a web application, and the
foundation the shared-directory feature is built on.

This **supersedes the protocol decision** in
`tuxdom-file-sharing-plan.md` (section 3). That
document chose NFSv4 with `sec=sys` and recorded the trust model it accepted;
this one replaces that choice with `sec=krb5p`, because per-user authentication
turned out to be a requirement rather than a preference. The rest of that plan —
the two-layer export/ACL model, the safety rules, the failure matrix — still
stands.

---

## 1. Why Kerberos, and what changed

The case is not really about file sharing. This product is an Active Directory
alternative, and AD is Kerberos. Version 2 built the web half of single sign-on
with OIDC; Kerberos is the same idea at the operating-system level — one ticket,
many services, no password touching any of them. Without it, the system has
central identity for web applications and central *accounts* for machines, but
no central authentication for anything else a Linux estate runs. Shared
directories are simply where that gap first shows.

The objection was never correctness. It was setup complexity, and it was a fair
objection: almost every Kerberos horror story is about a realm somebody created
by hand two years ago, a `krb5.conf` copied between machines and since drifted,
and a master key nobody can find.

**That objection has now been tested rather than argued about.**
`tests/vm/kerberos-test.sh` states one criterion:

> An administrator creates the realm from the console, a machine enrols, a user
> is created, and that user logs in on that machine holding a valid Kerberos
> ticket — with no manual `kadmin`, no hand-edited `krb5.conf`, no keytab copied
> by hand, and no shell command typed on any machine.

It reports **CRITERION MET, 20 checks, on real machines.** The obstacles were
systemd hardening, SELinux, and one file-path decision — ordinary engineering,
not Kerberos arcana. That is the evidence this plan rests on.

---

## 2. What is already built

Phase 1 is complete and proven on the VMs.

| Built | Where |
|---|---|
| Realm created from the console; idempotent; refuses an IP-addressed KDC; refuses a second realm | `services/Kerberos.groovy`, `tuxdom-kerberos` |
| Privileged work through a systemd socket, one short-lived root process per request | `tuxdom-kerberosd.socket`, `Kerberos.java` |
| Principals for users; **one password written to both stores in the same operation** | `Directory.setPassword` |
| Keytab issued per machine over the authenticated channel; key rotated on issue | `/api/v1/kerberos-keytab` |
| `krb5.conf.d` fragment from signed policy — the administrator's own file untouched | `tux_kerberos.c` |
| Name resolution without DNS, via a managed `/etc/hosts` block | `tux_kerberos.c`, `PolicyBuilder` |
| A ticket at login, `pam_krb5` **optional** so a dead KDC cannot lock anyone out | `tuxdom-authselect` |
| SELinux grants, narrow: a named file transition rather than a blanket rule | `tuxdom.te/.fc` |

Two design decisions worth preserving because they will be under pressure later:

- **The server still cannot become root.** `NoNewPrivileges=yes` stayed on; the
  socket side-car exists precisely so it could. The test asserts this, so a
  future shortcut fails loudly.
- **`pam_krb5` is optional, both lines.** Making it `required` would make every
  desk in the organization depend on the KDC being up. That is the horror story
  this product exists to avoid, and it will be tempting to "fix" it one day.

---

## 3. Gaps that must close before anyone relies on this

> **Closed.** All three were fixed and are proved by
> `tests/vm/kerberos-phase2-test.sh` (20 checks, 0 failures). The descriptions
> below are kept because they record what was wrong and why it mattered.

Found by inspection after the phase passed. The first is a security gap, not
tidying.

### 3.1 Disabling a person does not disable their Kerberos principal

**This is the serious one.** The product's whole leaver story is "somebody
leaves, an administrator disables their account." Today that stops console and
agent authentication and leaves the principal live — so a disabled person can
still obtain tickets and reach every Kerberos service, until somebody notices.

Fix: `Directory.setEnabled` must lock and unlock the principal
(`kadmin: modprinc +/-allow_tix`), through the same helper, with the same
"not fatal, but audited and reported" shape used for password changes.

### 3.2 Deleting a person leaves an orphan principal

`Kerberos.deleteUser` exists and is called from nowhere. A deleted user's
principal survives; recreating the username later inherits it. Hook it to user
deletion, and add a compliance check that reports principals with no
corresponding account.

### 3.3 The KDC database and master key are not backed up

There is a note on the server telling the administrator what to protect. That is
better than nothing and worse than doing it: `tuxdom-server-backup.service`
already exists and does not include `/var/kerberos/krb5kdc`.

Losing the stash file means every credential in the organization is
unrecoverable and the realm must be rebuilt from nothing — every machine
re-enrolled, every principal recreated. This is the highest-consequence gap in
the product.

Fix: include the KDC database and stash in the existing backup, verify the
backup can be restored into an empty realm, and make a missing or stale KDC
backup a dashboard alert.

---

## 4. Phase 2 — Kerberos becomes something to depend on

> **Status: items 1, 2 and 6 complete and tested; item 5 complete except clock
> skew; items 3 and 4 outstanding.**
>
> Proved on real machines by `tests/vm/kerberos-phase2-test.sh`:
> disabling an account stops the realm issuing it tickets and re-enabling
> restores them; deleting removes the principal; the backup carries the KDC
> database **and** its master key and a destroyed principal is recovered by
> restoring it, with the KDC running afterwards under SELinux enforcing; orphan
> principals and people still awaiting a Kerberos password are reported by name.
>
> Two bugs were found by doing it rather than by reading it. The restore
> recovered the database and left the KDC dead while reporting success, because
> the start was written `|| true` — the same shape that once turned a failed
> rollback into a success message. And files extracted from an archive keep the
> SELinux *user* part of their context, which plain `restorecon` does not reset;
> only `restorecon -F` does. Until that was found the KDC refused to start with
> "Permission denied while initializing krb5", naming neither SELinux nor the
> file.
>
> **Outstanding, and deliberately not claimed:**
>
> - **Ticket renewal over a long session** (item 3). Tickets are issued
>   renewable for seven days and that is verified; a renewal timer, and what
>   happens to a session that outlives the renewable window, are not.
> - **Service keytabs for daemons** (item 4). Every machine keytab already
>   carries `host/` and `nfs/`, which is what Phase 3 needs; keytabs for
>   arbitrary application daemons are not built.
> - **Clock skew reporting** (part of item 5). The agent does not report its
>   time, so there is no data to report from. A finding computed from a column
>   that does not exist would answer the question wrongly rather than not
>   answering it, so it is left out and named here instead.

1. **Account lifecycle** — 3.1 and 3.2 above, with tests that assert a disabled
   person cannot get a ticket and a deleted person's principal is gone.
2. **Backup and restore** — 3.3, including a *restore* test. A backup nobody has
   restored is a hope.
3. **Ticket renewal in practice.** `pam_krb5` obtains a renewable ticket; what
   happens to a desktop session left open for three days is currently untested.
   Verify renewal, and decide what a session past the 7-day renewable window
   does (it should ask the person to sign in, not fail obscurely).
4. **Service keytabs for daemons.** A long-running job cannot hold a user
   ticket; that is what keytabs are for. Needed before anything automated uses
   Kerberos.
5. **Monitoring.** KDC down, clock skew beyond tolerance, keytab `kvno`
   mismatch, and principals without accounts — all as findings in the existing
   compliance and alerting machinery, because each of them produces a failure
   whose message names something other than the cause.
6. **The migration story.** Users who existed before the realm hold a random
   placeholder password in the KDC and cannot use Kerberos until they next set
   their password. That is stated in the API response today; it needs to be
   visible in the console, with a way to see who is still waiting.

---

## 5. Phase 3 — Shared directories on Kerberos

The feature that prompted all of this. The two-layer model from the file-sharing
plan is unchanged; only the security flavour is:

- **Export layer** decides which *machines* may reach a directory —
  `/etc/exports.d/tuxdom.exports`, `sec=krb5p`.
- **Permission layer** decides what each *person* may do — POSIX ACLs, which now
  apply to an authenticated identity rather than a uid the client asserted.

`krb5p` gives authentication, integrity **and** privacy on the wire, which also
retires the NFS-over-TLS question raised earlier: with Kerberos, encryption
comes with the authentication rather than beside it.

Work:

1. Data model and console (`file_share`, `file_share_permission`,
   `file_share_mount`) with the refusal rules from the earlier plan.
2. Exporter agent: `nfs-server`, exports with `sec=krb5p`, ACLs, `nfs-idmapd`
   domain, firewall.
3. Importer agent: automount units with `sec=krb5p`, `_netdev`; never `fstab`,
   never `soft`.
4. `gssproxy` / `rpc.gssd` on both sides, and the `nfs/` service principal —
   already issued in every keytab.
5. **Permissions proved as the real users**: mary writes, jo is refused,
   everyone else reads — attempted as those people on real machines, never by
   reading the export file back.

---

## 5a. Phase 4 — Operations

> **Status: complete and tested** — `tests/vm/operations-phase4-test.sh`,
> 11 checks, 0 failures.
>
> The failures whose message names the wrong cause are now findings an
> administrator can act on: clock drift (reported by machine, at four minutes,
> before Kerberos's five-minute refusal turns it into an "authentication
> failure"), a silent exporter, a share with no permissions, and a share nobody
> mounts. Clock offset needed no new data collection — every signed agent
> request already carries the agent's clock, because the signature covers it to
> stop replays.
>
> Documentation is in `docs/operating-tuxdom.md`, including the platform
> prerequisite for `sec=krb5p` that cost this project a dozen debugging rounds:
> without `/proc/fs/nfsd/use-gss-proxy`, exports and permissions are correct and
> every mount is refused anyway.

---

## 6. Deliberately not in this plan

- **A replica KDC.** Correct for availability, and a second thing to keep in
  step. Revisit when a single KDC being down is actually intolerable.
- **Cross-realm trust**, including trust with a real Active Directory.
- **SMB/Windows clients.** Kerberos makes them possible without the NT-hash
  problem that ruled SMB out. Worth doing *if* Windows machines ever appear —
  not before.
- **Renaming or decommissioning a realm.** Not supported; document that the
  realm name is permanent once machines are enrolled.

---

## 7. Risks

| Risk | What it looks like | Mitigation |
|---|---|---|
| Master key lost | Realm unrecoverable; rebuild everything | 3.3, with a restore test |
| KDC down | New logins get no ticket; existing tickets keep working | `pam_krb5` optional; alerting; replica later |
| Clock drift | Everything fails, message names something else | Compliance check with a plain sentence |
| Hostname changes | Every keytab for that host invalid | Refuse silently-renaming machines; re-issue on re-enrolment |
| `pam_krb5` promoted to `required` by a well-meaning change | Fleet-wide lockout when the KDC blinks | The test asserts it is optional |
| Server unit weakened to allow `sudo` | Web request one bug from root | The test asserts `NoNewPrivileges=yes` |

---

## 8. Testing standard

The rule this project has learned the hard way, and which cost five false
failures in Phase 1 alone: **a test that fails for a reason outside the product
sends you to debug code that was never wrong.**

- Verify on real machines. Every Phase 1 obstacle was invisible from the API.
- Ask the machine the real question, not a convenient one. Checking that
  `/etc/krb5.conf` exists passes on a machine nothing has configured; checking
  that Kerberos can read a keytab is the real question.
- Test permissions **as the person**, by attempting the operation.
- Clean up. A share left mounted or a principal left behind becomes somebody
  else's false failure a week later.
- Look things up by id, never by name. The empty-variable match that revoked a
  production machine's credential came from exactly that shortcut.
