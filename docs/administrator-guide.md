# Tuxdom — Administrator Guide

*Domain services for Linux.*

This guide assumes you administer Linux computers competently. It does **not** assume you
know anything about LDAP, Kerberos, PAM, NSS, or certificate authorities, and you should
not need to learn any of them to use this product.

Each section is a task. Read the one you need.

| Task | Section |
|---|---|
| Install the server | [1](#1-install-the-server) |
| Add your first user | [2](#2-add-your-first-user) |
| Join a computer | [3](#3-join-a-computer) |
| Create a group | [4](#4-create-a-group) |
| Control who can log in | [5](#5-control-who-can-log-in) |
| Grant administrator rights | [6](#6-grant-administrator-rights) |
| Disable a user | [7](#7-disable-a-user) |
| Change a setting | [8](#8-settings) |
| Back up the server | [9](#9-back-up-the-server) |
| Restore the server | [10](#10-restore-the-server) |
| Upgrade the server | [11](#11-upgrade-the-server) |
| Troubleshooting | [12](#12-troubleshooting) |

---

## The idea in one page

One server holds your organization's people, groups, computers, and rules about who may
use what. Each managed computer runs a small agent that asks that server whether someone
may sign in.

You work in four nouns, and nothing else:

```
People        who exists
Groups        which people belong together
Computers     which machines you manage
Access        which groups may sign in to which computers
```

Two properties are worth knowing before you start, because they shape everything else:

- **Every computer keeps a local administrator account.** If the server is unreachable
  and the agent fails, that account still works. The software refuses to join a computer
  that does not have one. Do not delete it.
- **Laptops keep working offline.** Someone who has signed in to a computer before can
  sign in again with no network, for a configurable number of days. The trade is that
  disabling them centrally does not reach that laptop until it reconnects.

---

## 1. Install the server

You need a Linux machine with PostgreSQL. Everything else, including Java and Tomcat,
comes with the package.

```bash
sudo dnf install tuxdom-server                      # Fedora
sudo apt install ./tuxdom-server_0.1.0-1_all.deb    # Debian / Ubuntu

sudo tuxdom-server setup --organization "Your Organization"
```

That is the whole installation. `setup` creates the database and its login, generates this
server's signing key and certificate, loads the schema, starts the service, and prints
what you need:

```
  The tuxdom server is running.

    Console:      https://your-server:8443/
    Organization: Your Organization
    Sign in as:   admin
    Password:     pDYhYLbAMZ66RYSWENso
```

**Sign in, change that password, then delete
`/var/lib/tuxdom-server/first-admin-password.txt`.** The password is shown once and
cannot be recovered.

Installing the package on its own changes nothing and starts nothing — `setup` is the step
that does. You can run it whenever you are ready.

### About the certificate warning

Your browser will warn about the certificate the first time. That is expected: the
certificate is self-signed.

This is not a shortcut taken to save you work, and it does **not** weaken how computers
join. When a computer enrolls, it proves cryptographically that it reached your real
server, using the enrollment code as the shared secret — a machine impersonating your
server would present a different certificate and could not produce a matching proof. That
mechanism is what removes the need for a certificate authority, DNS records, and the
"do you trust this key?" prompt.

The warning is a browser limitation, not a security problem, because a browser has no
enrollment code to check with. If you would rather not see it, install a certificate from
any certificate authority: put it in `/etc/tuxdom/tomcat/server.xml` and set
`TlsCertificateFile` in `/etc/tuxdom/server.ini` to the same file, then
`systemctl restart tuxdom-server`. Both must name the same certificate — otherwise
joining fails, which is the right answer to something that would otherwise be
indistinguishable from an attack.

### Checking it

```bash
sudo tuxdom-server status
```

reports the database, the console, the signing key, the certificate, and when you last
took a backup, and says what to do about anything that is wrong.

---

## 2. Add your first user

**Users → New user.**

| Field | Notes |
|---|---|
| Login name | Becomes the POSIX user name on every computer. Lower-case letters, digits, hyphen, underscore. **Cannot be changed later** — it appears in file ownership. |
| Full name | Shown in the console and in `finger`-style listings. |
| Password | At least 8 characters. This is what they type at the login screen. |

The person now exists everywhere, but cannot necessarily sign in anywhere yet — see
[section 5](#5-control-who-can-log-in).

A new user gets a POSIX uid from a range starting at 1879048192, chosen so it cannot
collide with local accounts or container ranges. **uids are never reused**, even after a
user is deleted, so files an ex-employee left behind never get silently inherited by
someone new.

---

## 3. Join a computer

**On the server: Computers → Add computer.** You get a code like `7KR4-JM29-XT36`. It can
be used once and expires in fifteen minutes.

**On the computer:**

```bash
sudo dnf install tuxdom-client      # Fedora
sudo apt install ./tuxdom-client_0.1.0-1_amd64.deb   # Debian / Ubuntu

sudo tuxdom join your-server.example.com
```

It asks for the code. That is the whole procedure — the agent starts itself, and the
computer appears in the console within a few seconds. You do not edit any file on that
machine.

If it refuses with *"this computer has no local administrator account"*, create one first:

```bash
sudo useradd -m -G wheel localadmin        # Fedora
sudo useradd -m -G sudo  localadmin        # Debian / Ubuntu
sudo passwd localadmin
```

(`tuxdom join` names the right group for the machine you are on.)

That account is the machine's way back in if everything central fails. The refusal is
deliberate.

### Removing a computer

On the computer itself:

```bash
sudo tuxdom leave
```

This stops the agent, restores the login configuration exactly as it was before joining,
and deletes the cached policy and credentials. Local accounts are unaffected.

Use **Computers → Remove** in the console only for machines that no longer exist. Removing
a computer that is still running leaves it configured for an organization it is no longer
part of.

---

## 4. Create a group

**Groups → New group.**

Groups are how access is granted. Put people in groups, then give groups access to
computers. Assigning access to individuals works but does not scale — when someone
changes role you want to change one membership, not hunt through rules.

Group names, like login names, become POSIX group names and cannot be changed later.

A group that is still named by an access rule cannot be deleted. That is deliberate:
deleting it would change what the rule grants without the rule appearing to change.

---

## 5. Control who can log in

**Access.** Rules read as sentences:

```
Accounting        may sign in to    Accounting Computers
Developers        may sign in to    Developer Workstations
Linux Administrators  may use sudo on   all computers
```

Three things to understand, and they are the whole model:

**Nobody can sign in unless a rule says so.** A person with no rule granting them access
to a computer does not get in. A fresh installation ships with one rule — *everyone may
sign in to all computers* — so your first computer is usable. Delete it once you have
written the rules you actually want.

**"May not" always beats "may".** This is how you carve out an exception:

```
Everyone     may sign in to      the workshop PC
Bob          may NOT sign in to  the workshop PC
```

Bob is out, regardless of rule order.

**Sudo is separate from signing in.** A sudo rule grants sudo and says nothing about
whether the person may log in, and vice versa. Neither implies the other.

### Grouping computers

**Computer Groups** lets you name a set of machines once — "Accounting Computers" — so
rules refer to the group instead of being rewritten every time you add a machine.

### Checking your work

At the bottom of the Access screen, pick a person and a computer and press **Check**. It
tells you the answer *and the reason*:

```
mary is allowed by a rule: Accounting may sign in to Accounting Computers
mary has no rule granting access to this computer, so cannot sign in here.
```

The second message is the one people misread. It does not mean something is broken; it
means no rule covers that combination.

---

## 6. Grant administrator rights

Two different things share that name. Be clear which you want.

### Administering this product

**Users → open the person → tick "Can administer this organization".** They can then sign
in to this console and manage users, groups, computers, and access.

An administrator password is currently equivalent to root on every managed computer —
they can grant themselves sudo anywhere. Treat it accordingly. (Multi-factor
authentication for administrators is a Version 2 feature.)

The last administrator cannot be demoted or deleted; the console refuses, because an
organization with no administrator cannot be administered again without database surgery.

### sudo on managed computers

**Access → create a rule with "may use sudo on".** Typically:

```
Linux Administrators    may use sudo on    all computers
```

Then put people in that group. That is the whole procedure — nothing is edited on any
workstation. Sudo rights are delivered as membership of a group the agent serves, and the
`sudoers` file installed by the package is static and never rewritten.

If the agent stops, the group resolves empty and no central user has sudo. Local `wheel`
members are unaffected.

---

## 7. Disable a user

**Users → select the person → Disable.**

That is one action and it is the important one. The effect:

- **Immediately**, anywhere with a working network: they cannot sign in.
- **On a laptop that is offline**, their cached credential keeps working until that laptop
  reconnects, or until the cache expires (14 days by default).

That second point is a real gap and worth understanding rather than being surprised by. If
someone leaves under circumstances where that matters, disable them *and* recover the
laptop.

Prefer **Disable** to **Delete**. Disabling is reversible and keeps the audit history
attached to a real account. Delete only when you are sure — the uid is retired forever and
files that person owns become orphaned rather than being reassigned.

---

## 8. Settings

**Settings** holds the few things about this server you can change, and shows
where the rest of its configuration lives.

Editable here: the organization name, how long a laptop away from the network
may keep letting people in (the offline login window), and how many days without
contact before the dashboard calls a computer stale.

Shown but not editable: the POSIX id bases, which were fixed when the server was
installed — changing them would give every existing person a different uid on
every computer — and the settings that live in `/etc/tuxdom/server.ini`,
which are edited there and take effect on restart.

That second group is deliberate rather than an oversight. The file also holds
the database password and the path to the policy signing key, and the server can
read it but not write it. A console able to rewrite its own credentials would be
a much larger thing to defend than one that cannot.

Changing the offline login window takes effect on each computer at its next
check-in, and the screen says so.

Every change here is recorded in the audit trail.

---

## 9. Back up the server

### It already happens nightly

`tuxdom-server setup` turns on a nightly backup, so a server set up the
normal way is already backing itself up. It keeps the most recent 14 and deletes
older ones, so the disk does not fill quietly.

```bash
systemctl list-timers tuxdom-server-backup.timer   # when is the next one?
journalctl -u tuxdom-server-backup.service          # how did the last one go?
```

`tuxdom-server status` reports both whether backups are scheduled at all
and when the last one ran. Those are different questions: a server whose last
backup was yesterday looks healthy either way, and the difference is whether
there will be one tomorrow.

The schedule runs a little after midnight, with up to an hour of jitter so that
several servers installed from the same image do not all dump their databases at
the same moment. A machine that was switched off overnight backs up when it
comes back rather than skipping the day.

To turn it off, or back on:

```bash
sudo systemctl disable --now tuxdom-server-backup.timer
sudo systemctl enable  --now tuxdom-server-backup.timer
```

### Taking one yourself

```bash
sudo tuxdom-server backup
```

```
Backup created:
    /var/backups/tuxdom/2026-08-12-195546.backup

    users: 24
    computers: 41
    signing_key_included: yes
```

One file containing everything needed to rebuild: the database, the configuration, the TLS
certificate, and **the policy signing key**.

That last item is why you should not simply back up PostgreSQL and consider yourself
covered. Every managed computer verifies the policy it receives against a key it recorded
when it joined. A backup without that key restores cleanly, looks correct, and leaves every
computer in your organization unable to accept policy — with nothing appearing wrong until
someone tries to sign in.

Check `signing_key_included: yes` in the output. `status` will warn you if it is missing.

**The backup file contains private keys and your database password.** It is created `0600`.
Store it somewhere at least as protected as the server itself.

### Automatic backups

Add a systemd timer or a cron entry:

```
0 2 * * *  root  /usr/bin/tuxdom-server backup
```

`tuxdom-server status` reports how long ago the last backup ran.

---

## 10. Restore the server

```bash
sudo tuxdom-server restore /var/backups/tuxdom/2026-08-12-195546.backup
```

It prints what the backup contains and asks you to type the database name to confirm,
because this **replaces** the current contents.

Then restart the server. Managed computers pick up their policy at their next check-in,
within about five minutes. They do not need to re-join — provided the backup included the
signing key.

### Rebuilding onto a new machine

1. Install PostgreSQL and create an empty database with the same name.
2. Install the server.
3. Restore the backup.
4. Start the server.

If the new machine has a different TLS certificate, computers that pinned the old one
cannot connect and must re-join. Restoring the certificate from the backup avoids this.

---

## 11. Upgrade the server

```bash
sudo tuxdom-server upgrade
```

That is the whole procedure. It takes a backup first, checks there is disk space for one,
installs the new package, waits for the server to come back, and verifies it is answering
before reporting success — and if anything fails it says so and names the backup it made,
rather than leaving you to work out how far it got.

You can still upgrade by hand:

```bash
sudo tuxdom-server backup
sudo dnf upgrade tuxdom-server      # apt upgrade on Debian and Ubuntu
```

The difference is only that "back up first, every time" is then something you have to
remember, on the one operation where forgetting is least recoverable.

The package restarts the server itself if it was running, and replaces the deployed
application so the new version actually takes effect. Your configuration, database,
certificate, and signing key are untouched by an upgrade.

The server checks its database schema at startup and applies any pending migrations
automatically, one at a time, committing after each so a failure leaves the database at a
known version rather than half-changed. You will see this in the log:

```
upgrading the database from schema version 3 to 4
  applying 4: add computer groups and access rules
database is now at schema version 4
```

A server started against a database **newer** than it understands refuses to run and says
so, rather than corrupting it.

Agents do not all need upgrading at the same time. The server states which agent versions
it supports and refuses older ones with a message naming the version.

---

## 12. Troubleshooting

### What happened on this computer?

On any managed computer:

```bash
sudo tuxdom status          # can it reach the server? how old is its policy?
sudo tuxdom logs            # recent central-login activity
sudo tuxdom logs --since 1h
sudo tuxdom logs --user mary
sudo tuxdom logs --errors   # warnings and worse only
```

`status` answers the two questions that matter first — whether this computer can
reach the server right now, and how long ago its policy was last refreshed. A
computer with a running agent and month-old policy looks healthy until you ask.


Start here:

```bash
sudo tuxdom-server status      # on the server
sudo tuxdom status             # on a managed computer
```

Both report in plain language and tell you what to do next.

### "Nobody can sign in to any computer"

You probably deleted the last access rule. Access is default-deny. `status` says so
explicitly. Add a rule on the Access screen.

### One person cannot sign in to one computer

Access → **Check** with that person and that computer. It names the rule responsible, or
tells you no rule covers them.

### One computer cannot authenticate anyone

On that computer:

```bash
sudo tuxdom status
```

- *Agent: NOT RUNNING* → `sudo systemctl start tuxdom-agent`
- *Server connection failed* → check the network and that the server is up. People who
  have signed in to this computer before can still sign in offline.
- *The computer's clock is off by N seconds* → enable time synchronization:
  `sudo timedatectl set-ntp true`. Signed requests are rejected outside a 60-second
  window.

### A computer shows as "Not seen recently"

Its agent has not checked in for seven days. It may be switched off, off the network, or
its agent may have stopped. The machine still works for anyone who signed in previously.

### Someone is locked out after typing their password wrong

Repeated failures introduce a growing delay, per person **per computer**. It clears itself,
and a successful sign-in clears it immediately. There is nothing to unlock. The delay only
becomes significant under a sustained attack.

### I cannot log in to a computer at all

This is what the local administrator account exists for. Sign in with it and investigate.

If even that fails, boot to rescue mode and undo the login configuration.

On Fedora:

```bash
authselect select local --force
reboot
```

On Debian or Ubuntu:

```bash
rm -f /usr/share/pam-configs/tuxdom
pam-auth-update --package
# then remove "tuxdom" from the passwd, group and shadow lines of
# /etc/nsswitch.conf
reboot
```

The machine will then use local accounts only. Nothing central is required to recover a
computer.

### Where the logs are

```bash
sudo tuxdom-server logs --since 1h
sudo tuxdom-server logs --user mary
```

On a managed computer, the agent logs to the system journal:

```bash
sudo journalctl -u tuxdom-agent -n 50
```

The console's **Audit** screen shows the same events with search and filtering, and is
usually the faster way to answer "who changed what".

---

## What this product deliberately does not do

Knowing the boundary saves you looking for features that are not there by design:

- It does not manage Windows computers or interoperate with Active Directory.
- It does not run commands on your machines. Use Ansible or similar.
- It does not deploy software or manage configuration.
- It is one server. There is no replication or failover — restore from backup instead.
- It supports Fedora, Debian and Ubuntu LTS, for both the server and the clients.
  No other distribution is supported.
