# Phase 7 — the Version 1 acceptance demonstration

Product plan §28 lists nineteen steps and says: *"If this demonstration is
simple and reliable, the project has succeeded."* This runs them on four clean
virtual machines and times the operations §35 puts a limit on.

```sh
tests/acceptance/provision.sh      # four clean machines
tests/acceptance/phase7-demo.sh    # the nineteen steps
```

Result: **48 checks, 0 failures**, twice in a row from freshly provisioned
machines.

## The machines

| Machine | Address | Role |
|---|---|---|
| `sd-server` | 192.168.122.70 | the server (Fedora 44) |
| `sd-acct1` | 192.168.122.71 | Mary's laptop, Accounting (Fedora 44) |
| `sd-acct2` | 192.168.122.72 | Accounting (Debian 13) |
| `sd-dev1` | 192.168.122.73 | Developers (Fedora 44) |

One of the three computers is Debian on purpose. A demonstration run entirely on
one distribution would not show that the two supported ones behave identically,
which is most of what Version 1 promises.

## Two rules the script follows

**Every administrative action goes through the console's own API over HTTPS.**
§35 requires that common administration need no shell access to the server, so a
demonstration that quietly used `psql` or `ssh` to set something up would not be
demonstrating that. The only thing done on the server by shell is installing the
package.

**Logins are real.** A managed computer is asked to log a person in through PAM,
and its answer is the result. Nothing reads the database and calls that a login.
`login-probe.py` drives `su -`, which runs the full authenticate/account/session
stack, so a refusal here is the refusal a person would meet.

## Measured against §35

| Requirement | Result |
|---|---|
| Server installation needs no manual file editing | two commands, nothing edited |
| Joining a client needs no manual PAM editing | verified per machine after joining |
| Common administration needs no shell access | every step above done over the API |
| A user created in under a minute | 1s |
| A computer joined in a few minutes | 1s each; 44–131s including package install |
| Disabling a user is one obvious action | one call |
| Errors suggest what to do next | the console explains a refusal in a sentence |
| Backup and restore each have one command | `tuxdom-server backup` |

## What the demonstration exposed

Nothing in the product. Every failure in the first three runs was in the
harness, and each is worth recording because each one *looked* like a product
bug until it was chased down:

1. **A fresh Debian image has no package lists**, so installing the `.deb`
   could not resolve its dependencies. `apt-get update` first.
2. **`ssh` reads standard input**, so the first `ssh` inside
   `while read ... done <<< "$LIST"` swallowed the rest of the list — three of
   four machines silently never got their hostname set, and every later step
   that named a machine failed for reasons that looked like something else.
   `ssh -n`.
3. **The membership API takes one member at a time**, not a list. The script
   passed arrays, the server correctly rejected every call and said so, and the
   script discarded the response and carried on — after which five steps failed
   as though group-based rules were broken. The lesson is in the script now: an
   RPC helper that reports a failure rather than swallowing it.
4. **Assertions that could not fail.** `ComputerGroups.get` returns *every*
   computer with a `member` flag, so grepping the response for a hostname
   passed whether or not anything had been added. Both membership checks now
   test the flag.
5. **`sudo`'s first-use lecture contains the word "password"**, so a
   prompt-matching probe answered the lecture and had nothing left for the real
   prompt. `sudo -S` reads the password from stdin; no pty, no prompt matching.

## A note on the default access rule

A fresh database seeds one permissive rule — everyone may log in everywhere — so
that a new installation is usable before any rules exist. Group-based rules mean
nothing while it is in place, so step 7 removes it, and steps 8 and 9 (Mary
allowed on Accounting machines, refused on the Developer machine) are precisely
the check that it is gone and that the real rules are doing the work.

This is worth an administrator's attention: the default is *useful* rather than
*restrictive*, and §35 asks for defaults that are "safe and useful". The
resolution taken here is that the console shows the rule in the access list and
`Access.explain` will say why any given person can reach any given computer, so
the permissive default is visible rather than hidden — but a deployment that
cares should remove it, as this demonstration does.
