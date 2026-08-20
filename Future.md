# Future — Functional Gaps Against Active Directory

What this system does not do that Microsoft Active Directory does, assessed against
what is actually built today (`admin/schema.sql`, `admin/src/main/backend/services`,
`client/`, `docs/administrator-guide.md`) rather than against the plans.

This is a gap inventory, not a commitment. Several entries are gaps the product is
right to keep — they are listed so the boundary is a decision on record instead of an
oversight.

---

## 0. What already covers the AD use case

For the gaps below to mean anything, the baseline has to be stated. The system already
provides: central users and groups; machine enrollment with per-machine credentials;
per-computer and per-computer-group login authorization; central `sudo`; central
disable; password policy; MFA and passkeys; administrator roles; an audit trail;
central SSH keys; a signed policy engine including software package enforcement;
inventory and compliance search; coordinated agent upgrades; service accounts and API
credentials; OIDC single sign-on for web applications; a Kerberos realm with a ticket
at login; `krb5p` shared directories with central per-user and per-group ACLs; and
backup and restore.

That covers most of what a small or medium organization actually buys Active Directory
for.

---

## 1. Gaps that would block real adoption

### 1.1 No second server

Active Directory's most-used property is not a feature — it is that a domain controller
dying does not stop the company. This system is one server: no replication, no replica
KDC, no sites or subnets, no read-only controller for a branch office.

The offline credential cache and `pam_krb5 optional` mean existing users keep logging
in when the server is down. What stops: new enrollments, policy changes, password
changes, fresh Kerberos tickets, and the console. AD's answer is multi-master
replication; ours is restore from backup, which is hours rather than seconds.

The Kerberos plan already records a replica KDC as deliberately deferred
(`tuxdom-kerberos-plan.md` §6).

### 1.2 No LDAP endpoint

The largest interoperability gap in practice. OIDC covers modern web applications;
LDAP covers the long tail that will never speak OIDC — VPN concentrators, NAS boxes,
multifunction printers, Jenkins, GitLab, Grafana, Zabbix, Nextcloud, pfSense, Synology.

Today every one of those keeps its own separate user list, which is precisely the
problem this product exists to eliminate.

A read-only LDAPS front end over the same PostgreSQL database would close this without
reintroducing any of the complexity the product avoids. Administrators would still
never configure LDAP; they would only enter a bind account into the appliance that
needs one.

### 1.3 No RADIUS or 802.1X

AD plus NPS is how organizations put wireless, VPN, and switch ports on domain
credentials. Without RADIUS, wireless and remote access stay on a separate credential
store, so "one place to disable a person" is not actually true for the network edge.

### 1.4 No PKI

AD Certificate Services auto-enrolls machine and user certificates, which is what makes
EAP-TLS, VPN, S/MIME, and smart-card (PKINIT) logon possible. Nothing here issues a
certificate to a client. This is also what makes §1.3 hard to do properly rather than
merely with passwords.

### 1.5 No Windows, no macOS, no SMB

No domain join for Windows. No SMB, which in practice means macOS and Windows cannot
use the shared directories at all — NFSv4 with `sec=krb5p` is a Linux-only story. No
printer publishing.

The Kerberos work removed the original blocker: with Kerberos there is no NT-hash
problem, so SMB is now possible. The plan records it as "worth doing *if* Windows
machines ever appear — not before."

### 1.6 No integrated DNS

Active Directory *is* the DNS server for the domain. Machines register their own A
records at join, and clients locate the domain by SRV lookup with no client-side
configuration.

This system pushes a managed `/etc/hosts` block through signed policy
(`tux_kerberos.c`, `PolicyBuilder`). That works at small scale, but it is O(n²) fan-out,
it only reaches machines running the agent, and there is no service discovery for
anything else on the network.

### 1.7 No trusts, no cross-realm, no federation

No federation with another organization, no trust with a real Active Directory, and —
most consequentially — no coexistence during a migration.

Nobody displaces Active Directory in one weekend. Without a coexistence period, the
addressable market is greenfield installations only. Cross-realm trust is listed as
deliberately out of scope in the Kerberos plan; that decision is worth revisiting
specifically as a *migration* feature rather than as an interoperability feature.

### 1.8 No OU tree and no scoped delegation

Four fixed, organization-wide roles, enforced in the schema
(`admin_role`, `CHECK (code IN ...)`) and defined in `com.tuxdom.auth.AdminRoles`.

Active Directory delegates "may reset passwords, but only for the Nashville OU." That
cannot be expressed here. Nor can policy inheritance down a tree with block, enforce,
and security filtering.

---

## 2. Real gaps the product may be right to accept

Each of these is a genuine functional difference. Most are consequences of the founding
decision to reproduce the administrative outcome rather than Microsoft's implementation.

### 2.1 No nested groups

There is no parent-group relationship anywhere in the schema. AD estates routinely build
role-based access out of group-within-group.

This is a genuine gap and comparatively cheap to add. It is the best value-per-effort
item on this entire document.

### 2.2 Group Policy breadth

No logon or logoff scripts, no drive mappings, no roaming profiles, no folder
redirection, no loopback processing, no WMI filters, no arbitrary settings. What exists
is a curated setting catalog plus package lists, delivered as one signed document.

This is deliberate and defensible. The honest gap is that there is **no escape hatch at
all**: no "push this file," no "run this command once." The administrator guide's answer
is to use Ansible, which is a fair answer as long as it is stated plainly rather than
discovered.

### 2.3 No managed service account equivalent, no constrained delegation

AD rotates group-managed service account passwords automatically, and Kerberos
constrained delegation (S4U2Proxy) lets a service act on a user's behalf against a
backend. What exists here is API credentials, which are an application concept, not a
Kerberos service identity.

### 2.4 No account lockout

The system uses backoff keyed by address and username instead (`services/Mfa.groovy`),
and the reasoning recorded there is sound.

The gap is not technical. Compliance questionnaires ask for a lockout policy by name,
and "we use exponential backoff, which is strictly better" loses that argument with an
auditor holding a checkbox.

### 2.5 No audit export

Audit events live in the database and the console. There is no syslog, no SIEM feed, no
scheduled export. Any organization with a security operations team will ask for one.

### 2.6 Fixed schema

The directory schema is fixed. No custom attributes, no application-extensible objects
(the Exchange pattern). Fine until HR wants employee ID and cost center to live beside
the user.

### 2.7 Clock drift is detected but not managed

Domain controllers are the time hierarchy for an AD domain, and Kerberos hard-fails at
five minutes of skew. This system reports drift at four minutes — good diagnostics,
using clock data the signed agent request already carries — but nothing manages `chrony`
or `systemd-timesyncd` on the fleet.

Small, cheap, and it will eventually bite someone.

### 2.8 Agent-only, three distributions

Active Directory manages Windows natively with nothing installed. Every machine here
requires the agent, and only Fedora, Debian, and Ubuntu LTS are supported.

### 2.9 No provisioning integrations

No SCIM, no HR-driven joiner/mover/leaver flow, no Entra ID or Microsoft 365
directory sync, and no scripting surface comparable to the PowerShell AD module beyond
the existing API.

### 2.10 Self-service password reset

A user can change their own password through the portal (`services/Profile.groovy`).
There is no self-service *reset* for a user who has forgotten it — an administrator sets
it. SMTP already exists in the product for alerting (`ops/AlertMail.java`), so the
missing part is the token flow and its abuse controls, not the plumbing.

---

## 3. Ranking

If the goal is to move from "manages Linux logins" to "runs the network":

| Rank | Item | Why it is first |
|---|---|---|
| 1 | LDAP endpoint (§1.2) | Unlocks the entire long tail of appliances in one piece of work |
| 2 | Replica server / replica KDC (§1.1) | The single objection every experienced administrator raises |
| 3 | RADIUS + certificates (§1.3, §1.4) | Do them as one project; RADIUS without certs is half a feature |
| 4 | Nested groups (§2.1) | Cheapest real capability on the list |
| 5 | Cross-realm trust, framed as migration (§1.7) | Turns a greenfield-only product into a replacement product |

Everything in the founding "deliberately not doing" list — Group Policy breadth,
forests, schema extensibility, general configuration management — should stay a no.
That boundary is the product.
