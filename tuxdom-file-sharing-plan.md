# Shared Directories — Implementation Plan

Central administration of directories shared between managed computers: one
machine offers a directory under a name, other machines mount it wherever they
like, and who may read or write is decided centrally per user, per group, or for
everyone.

This is new. Nothing in Versions 1 or 2 touches file sharing; there is no
export, mount, NFS, or SMB code anywhere in the product, and neither existing
plan mentions it.

---

## 1. What this adds, in ordinary words

**On the machine offering the directory (the exporter):**

```text
Share a directory

    Directory on this computer:   /srv/projects/accounts
    Share it as:                  accounts

    Who may use it:
        Everyone                       [ Read only ▾ ]
        Group "accounting"             [ Read and write ▾ ]
        User  "mary"                   [ Read and write ▾ ]
        User  "contractor-jo"          [ No access ▾ ]
```

**On a machine using it (the importer):**

```text
Use a shared directory

    Share:            accounts   (offered by sd-files1)
    Put it at:        /home/mary/work/accounts
```

The name the exporter publishes and the place the importer puts it are
deliberately unrelated. One directory can appear at a different path on every
machine that uses it, which is what the request asks for and is also how people
actually work.

---

## 2. What already exists to build on

This is a smaller job than it looks, because the hard part is already done.

| Already built | Why it matters here |
|---|---|
| Centrally allocated POSIX uids and gids (`uidBase`, consistent fleet-wide) | The same person is uid 1879048211 on every machine. Without this, file ownership means nothing across a network. |
| Signed policy documents fetched by every agent | The share catalogue and mount list travel the same way, with the same signature and version checks. |
| Access rules with subjects (user/group) and targets | The permission model already exists in the console and in `AccessRules`; shares are a new permission alongside LOGIN, SSH and SUDO. |
| Machine credentials (ed25519) and enrollment | The server knows which machines are genuinely part of the organization — the basis for deciding which may mount anything at all. |
| An SELinux policy module for the agent | New file-server operations need grants, and there is a place to put them. |
| Compliance reporting and inventory | "Is this share actually exported?" and "is this mount actually mounted?" are compliance findings, not a new mechanism. |

The one genuinely new thing is that the agent must now configure a *service*
(an NFS server) rather than only local identity.

---

> **Superseded in part.** Section 3's protocol choice (NFSv4 with `sec=sys`)
> was replaced by `sec=krb5p` — see
> `tuxdom-kerberos-plan.md`. Per-user
> authentication turned out to be a requirement, and the trust model this
> section accepts below is exactly what Kerberos removes. Everything else here
> — the two-layer export/ACL model, the safety rules, the failure matrix —
> still applies.

## 3. The central design decision

**Two layers do two different jobs, and conflating them is the mistake to
avoid.**

Network file protocols grant access *per machine*. POSIX permissions and ACLs
grant access *per user*. The request is per user, per group, and everyone — so
the per-user half cannot be done with exports.

| Layer | Granularity | Mechanism | Answers |
|---|---|---|---|
| Export | per machine | `/etc/exports` | Which computers may reach this directory at all |
| Permissions | per user / per group / everyone | POSIX ACLs (`setfacl`) on the exporter's filesystem | What each person may do once they reach it |

So a share is exported read-write to the machines that may use it, and the
read-only/read-write decision *for a person* is an ACL on the directory. This
works precisely because uids are centrally consistent — a design that a product
without central uid allocation could not use.

A share whose every entry is read-only is additionally exported `ro`, as a
second layer that does not depend on the ACLs being right.

### Why NFSv4 rather than SMB

- The fleet is Linux, the agent is C, and NFSv4 is the native answer.
- SMB would authenticate each user individually, which is genuinely better —
  but it needs NT-format password hashes. This product stores Argon2id/PBKDF2
  hashes, which cannot be converted, so supporting SMB per-user authentication
  would mean **storing a second, far weaker hash of everybody's password**. That
  is a large security regression bought for one feature, and it is refused.
- NFSv4 is a single port (2049), which is far easier to reason about and
  firewall than NFSv3's portmapper.

### The trust model, stated plainly

With `sec=sys` — NFS's standard mode — **the server believes the uid the client
sends**. Anyone with root on an enrolled machine can present themselves as any
uid and read anything that uid may read.

This must be written in the console next to the feature, not buried here,
because an administrator will otherwise reasonably assume that "mary: read only"
is enforced against mary rather than against her machine.

What bounds it:

- only enrolled machines are exported to, and enrollment is a credentialed
  operation;
- `root_squash` is always on, so client root is not server root;
- a machine can be removed from a share, or revoked entirely, centrally.

What would fix it properly is Kerberos (`sec=krb5p`), which needs a KDC. That is
a large subsystem and is deliberately out of this plan — but the data model
below keeps a per-share `security` column so it can be added later without a
migration that changes meaning.

---

## 4. Data model

```
file_share
    file_share_id
    computer_id          the exporter
    name                 what it is called on the network ("accounts")
    local_path           the directory on the exporter
    enabled
    read_only            true when nobody has write access (belt and braces)
    security             'SYS' now; 'KRB5P' reserved
    comment
    created, modified

file_share_permission
    file_share_permission_id
    file_share_id
    subject_type         'USER' | 'GROUP' | 'EVERYONE'
    subject_id           null when EVERYONE
    access               'NONE' | 'READ' | 'WRITE'

file_share_mount
    file_share_mount_id
    file_share_id
    computer_id          the importer
    mount_point          where it goes on that machine
    read_only            the importer may mount ro even where they could write
    automount            default true
    enabled
```

Notes that matter:

- `file_share_permission` mirrors the shape of `access_rule_subject`, so the
  console's existing subject picker is reused rather than reinvented.
- **`NONE` is explicit and wins over everything.** "Everyone: read; contractor-jo:
  none" must be expressible, and must not depend on ordering.
- Deleting a group or user cascades, and — following the lesson already learned
  with access rules — a permission left with no subject is deleted rather than
  left reading as "a deleted group may write".

---

## 5. The exporter's agent behaviour

On each policy refresh, for every share this computer offers:

1. **Verify the directory.** Exists, is a directory, is not a refused path
   (see §7). Create it only if the administrator asked for that explicitly.
2. **Apply the ACLs.** Compute the wanted ACL from the permission rows and apply
   it with `setfacl`, including a *default* ACL so new files inherit it. Nothing
   is applied recursively without the administrator asking, because a recursive
   ACL change on a large tree is slow and destructive of local intent.
3. **Write the export.** Own file, `/etc/exports.d/tuxdom.exports`, never
   the administrator's `/etc/exports` — the same rule the product already
   follows for sshd and PAM configuration.
4. **Reload.** `exportfs -ra`.
5. **Ensure the service.** `nfs-server` enabled and started; the firewall opens
   2049 only while at least one share exists.
6. **Report.** What is exported, and any share that could not be.

The export list names the *machines* permitted by the mount rows, by address —
never `*`. A share nobody imports is exported to nobody, which is correct and
also means an accidental share grants nothing until someone is given it.

---

## 6. The importer's agent behaviour

For every mount this computer should have:

1. Create the mount point if absent, owned as the administrator specified.
2. Write a systemd unit — **not `/etc/fstab`**.
3. Use an automount unit by default.

**Why automount is not a detail.** A hard NFS mount to a server that is down
blocks every process that touches the path, including `df` and shell completion,
and it blocks *boot* if listed in fstab. A laptop that leaves the office would
hang. With `x-systemd.automount` plus `_netdev`, the mount is attempted on first
access and its failure is local to whoever touched it.

Soft mounts are **not** used: `soft` turns a server outage into silent write
errors and truncated files. An unresponsive server should make things wait,
visibly, not corrupt data quietly.

A mount that is removed centrally is unmounted, and the unit removed. A busy
mount is reported rather than forced — pulling a filesystem out from under a
running program is a way to lose work, and "could not unmount, files are open"
is a compliance finding a person can act on.

---

## 7. Safety rules

These exist because each one is a way to destroy a machine or leak everything on
it, and every one should be refused by the server, not by the agent.

- **Refused export paths**: `/`, `/etc`, `/boot`, `/dev`, `/proc`, `/sys`,
  `/run`, `/var/lib/tuxdom`, and any path containing `..`.
- **Home directories** may be shared but require an explicit acknowledgement,
  because `/home` exported read-write to everyone is a fleet-wide compromise.
- **Mount points** may not be `/`, `/etc`, `/usr`, `/var`, `/boot`, or a path
  inside `/var/lib/tuxdom`. Mounting over a system directory bricks the
  machine remotely.
- **A non-empty mount point** is a warning, not a refusal — it hides data rather
  than destroying it, and there are legitimate uses.
- **Share names** are unique per exporter, and restricted to letters, digits,
  hyphen and underscore, because they end up in unit names and paths.
- **A share cannot be exported by a computer that is not enabled**, and revoking
  a machine removes its exports as well as its credential.

---

## 8. Console

One new screen, "Shared directories", in the plan's ordinary-words style:

- a list of shares, showing exporter, name, path, and who may use them as
  sentences ("accounting may read and write; everyone else may read");
- an editor reusing the existing subject picker;
- for each share, which computers mount it and where;
- the honest sentence about the trust model, on the screen, not in a manual.

The self-service portal gets a read-only "Shared directories you can use" list,
so an employee can find out where something is mounted without asking.

---

## 9. Failure modes to design for

| Situation | Required behaviour |
|---|---|
| Exporter is down | Importers' automounts fail on access, visibly; nothing hangs at boot |
| Share removed centrally | Unmounted where idle, reported where busy |
| Two shares with one name on one exporter | Refused at creation |
| ACL cannot be applied (filesystem without ACL support) | Share reported non-compliant, and **not exported at all** — an export whose permissions could not be applied is worse than no export |
| uid not yet present on the exporter | Share waits and reports, rather than writing an ACL for a numeric uid that means nothing |
| NFS not installed | Reported as a finding; the agent installs it only if software policy says so |
| Mount point occupied by another mount | Refused, reported |

---

## 10. Phases

1. **Data model and console.** Tables, services, screens, and the refusal rules.
   Nothing touches a machine. Testable entirely through the API.
2. **Exporter agent.** Export file, ACLs, service, firewall, reporting.
   Verified on a real VM: a directory really is exported, with really the right
   ACLs.
3. **Importer agent.** Automount units, mount points, unmount on removal.
4. **Permissions, proved.** The part that matters: mary can write, jo cannot,
   everyone else can read — verified as those users, on real machines, not by
   reading the export file back.
5. **Failure and compliance.** Exporter down, share withdrawn while busy,
   non-compliant states reported.
6. **Documentation.** Operating guide, trust model, and the security review
   entry.

---

## 11. Deliberately not in this version

- **Kerberos.** The right fix for the trust model, and a subsystem of its own.
- **SMB/Windows clients.** Costs a second password hash; see §3.
- **Quotas, snapshots, replication.** Storage administration, not identity.
- **Automatic conflict resolution between machines.** NFS is not a sync tool and
  should not be presented as one.

---

## 12. Testing

The project's own history sets the standard, and these are not optional:

- **Every phase is verified on real machines.** "The API passes" has been wrong
  about the product at every phase of this project so far; a share that exists
  in the database and not in `/etc/exports.d` is worth nothing.
- **Permissions are tested as the actual users**, by writing files and having
  the write refused — never by reading configuration back.
- **The suites clean up after themselves.** Every test that creates a share must
  remove it, and every test that mounts something must unmount it. A mount left
  behind on a test machine is exactly the kind of litter that has already caused
  false failures here.
- **A test that cannot identify its own object does nothing.** Shares and mounts
  are looked up by id, never by name or hostname; the empty-variable match that
  revoked a production machine's credential came from exactly that shortcut.
- **The demonstration is end to end**: one machine shares a directory, another
  mounts it somewhere with a different name, one user writes, another is
  refused, the share is withdrawn, and the mount goes away.
