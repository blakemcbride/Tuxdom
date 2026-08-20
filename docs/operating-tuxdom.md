# Operating Tuxdom

*Domain services for Linux.*

This is the guide for the person who runs the server. It is deliberately short.

Version 2 added single sign-on, policy, software management, inventory, agent
upgrades, and API credentials — roughly four times the capability of Version 1.
The plan's exit criterion for the final phase is that it "remains as
understandable to operate as Version 1 despite having substantially more
capability", and the way that was pursued is by **not adding operational
surface**: no new daemon, no queue, no scheduler, no alert lifecycle, no
notification framework. The list of things that can be misconfigured is close to
what it was.

---

## The whole system

```
   tuxdom-server          one Java service, one PostgreSQL database
            │
            │  HTTPS, request-signed with each machine's key
            │
   tuxdom-agent           one C daemon per managed computer
     ├── NSS module              users and groups come from the agent
     ├── PAM module              logins are checked by the agent
     └── policy cache            a signed document, so offline still works
```

Applications talk to the server over OpenID Connect. Scripts talk to it with
read-only API credentials. Neither has any other way in.

---

## The five-minute check

Open the dashboard. It answers "is anything wrong" in one line, and lists what.
If it says *Nothing needs attention*, nothing needs attention.

Then, when something is odd:

| Question | Where |
|---|---|
| Is the server itself healthy? | **Diagnostics** — it signs a policy, writes to the database, and checks the schema, rather than reading settings back to you |
| Why does this computer have this setting? | **Policy → Explain** — every policy that had something to say, in order, and which won |
| What would this policy do if I saved it? | **Policy → Simulate** — before-and-after per computer; changes nothing |
| What happened? | **Audit** — every administrative action, login, and agent upgrade |

---

## Things that will bite you, in rough order of likelihood

**`sshRootLogin` and `sshPasswordAuthentication`.** These take effect on every
computer the policy reaches, at once. If you administer machines by logging in
as root over SSH, switching root login off takes that away everywhere and the
way back is each machine's console. Set up your own account with sudo first. The
setting's help text says so; this says so twice because it happened to the person
who wrote it.

**A policy applies to more computers than you meant.** Simulate it. An
assignment to *all computers* cannot be tried on one machine, which is exactly
when simulation is worth the click.

**An agent upgrade.** Publish the release, set the rollout to a stage containing
one test computer, advance it, and look. The agent verifies itself after
upgrading and rolls back if it cannot serve logins — but a rollback still means
a machine that spent a few minutes not working.

**Prohibited software.** Removal refuses when anything else depends on the
package, which is the safe half of the feature. The unsafe half is not offered:
this system will not remove `openssh-server`, `systemd`, `sudo`, the kernel, or
its own client, whatever a policy says.

**API credentials are read-only.** There is no write scope. If you want a script
to change something, it holds an administrator's session, not a token.

---

## When a computer stops working

In order, because each step rules out the one below it:

1. **`systemctl status tuxdom-agent` on the machine.** Active?
2. **`journalctl -u tuxdom-agent -n 50`.** The agent says why in words —
   "cannot run /usr/bin/systemd-run (Permission denied)", "the new agent is
   running but does not answer name lookups". These messages exist because
   diagnosing them from the server was impossible.
3. **`getent passwd <a central user>`.** If this answers, NSS works and the
   problem is PAM or policy. If it does not, the agent is not serving.
4. **Check the dashboard.** A computer that has not checked in for a week is
   listed there, and the reason is usually that it is switched off.

**A local account always works.** The emergency administrator account created at
installation does not depend on the agent, the server, or the network. If
central login is broken, that is how you get in. Do not delete it.

---

## Backups

Back up the PostgreSQL database and `/var/lib/tuxdom-server`. The second
contains the policy signing key: **without it, every agent rejects every policy
and no managed computer will accept a new one.** A database restored without
that key is a fleet that has to be re-enrolled by hand.

Nothing else on the server is irreplaceable.

---

## Email

Optional. Set `SmtpHost` in `application.ini` and administrators with an email
address receive the alert digest — the same list the dashboard shows, sent
**only when something needs doing**. A daily message saying all is well is how
people learn to filter these, and then the one that matters is filtered too.

Authenticated submission and STARTTLS are not supported. Point `SmtpHost` at a
local relay that handles them; that keeps a mail provider's credentials out of
this application's configuration, which is where they should not be anyway.

---

## What this system deliberately will not do

Knowing the boundaries is part of operating it:

- **Run arbitrary commands on managed computers.** Version 2 plan §21 refuses
  this outright. It would turn an identity system into a remote-execution
  platform, and the blast radius of a mistake changes completely. Use Ansible.
- **Recover a secret.** API tokens, client secrets, and passwords cannot be
  shown again. Issue a new one and revoke the old.
- **Grant a write scope to a script.** See above.
- **Let a service account log in to a computer.** They are not in the user
  population at all, so there is no switch to leave in the wrong position.
- **Remove a package something depends on.** It reports and declines.

---

## Upgrading the server

Stop it, install the new package, start it. Schema migrations run at startup and
are logged; the server refuses to serve if the database is at a version it does
not expect, rather than running against a schema it half-understands.

A server upgrade does not require the agents to be upgraded. The supported agent
range is stated in the console under **Agent updates**, and computers approaching
the end of that range are listed there before the day they stop working.


## Passkeys need a hostname

A browser refuses to create or use a passkey on a server reached by IP address:
the relying party id must be a real domain name, and Chrome answers "This is an
invalid domain" before any of this server's code runs.

So an installation that people reach as `https://192.168.1.10:8443` cannot offer
passkeys at all, however it is configured. Give the server a name in DNS (or in
the clients' hosts files) and use that name in the browser. Everything else --
passwords, second factors, single sign-on, agent enrollment -- works either way.

A passkey is also bound to the exact name it was registered under. Changing the
server's hostname invalidates every passkey at once, with nothing in the
interface to explain why they stopped working, so treat the name as permanent
once passkeys are in use.

## Shared directories and the realm: what to watch

Three things fail in ways whose error message names something else. Each is
reported as a finding rather than left to be discovered:

**Clock drift.** Kerberos refuses anything more than five minutes out and
reports it as an authentication failure, so a drifting clock looks like a
password problem. `services/Kerberos.health` reports any computer beyond four
minutes, by name. Nothing extra is collected to measure it — every signed agent
request already carries the agent's own clock, because the signature covers it
to prevent replays.

**A share nobody mounts** is exported to nobody. That is deliberate — an
accidental share grants nothing until somebody is given it — but it means a
share can exist and do nothing, so it is reported.

**A share with no permissions** grants nothing to anybody, which is almost never
what was meant.

`services/FileShares.health` also reports an exporter that has stopped checking
in, because its shares will then fail in a way that looks like a network problem.

### Backing up the realm

`tuxdom-server backup` includes the Kerberos database **and its master
key stash**. Both or neither: a database backed up without the key that decrypts
it restores to something nobody can open, which looks like protection and is
not. The manifest states plainly whether each is present.

Restoring relabels the restored files with `restorecon -F`. Plain `restorecon`
resets the type but leaves the SELinux *user* part as it was in the archive, and
the KDC then refuses to start with "Permission denied while initializing krb5" —
naming neither SELinux nor the file.

### What a Kerberos NFS share needs from the platform

`sec=krb5p` requires a working NFS GSS acceptor in the kernel — in practice
`/proc/fs/nfsd/use-gss-proxy`, which gssproxy writes at startup. On a machine
without it, exports and permissions are configured correctly and every mount is
still refused with "access denied by server". Check for that file before
diagnosing anything else; `sec=sys` mounting the same export while every
Kerberos flavour fails is the signature of this problem.
