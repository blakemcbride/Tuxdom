# Tuxdom
## Version 2 Development Plan

**Assumption:** Version 1 is complete, stable, and deployed successfully.

Version 1 established the essential foundation:

- centralized users;
- centralized groups;
- centralized computers;
- computer groups;
- login authorization;
- centralized sudo authorization;
- machine enrollment;
- offline login;
- audit logging;
- a web administration console;
- backup and restore;
- simple installation and upgrades.

Version 2 should build on that foundation without changing the product's central philosophy:

> **Simple to install. Simple to understand. Simple to operate.**

Version 2 should make the system substantially more useful in a real corporate environment while avoiding the complexity of Active Directory, Intune, SCCM, Puppet, Ansible, or a traditional enterprise identity stack.

---

# 1. Version 2 Objective

Version 2 should add four major capabilities:

1. **Stronger authentication**
2. **Single sign-on for applications**
3. **Central SSH identity management**
4. **Simple computer policy management**

The result should allow an organization to manage not only who may log into computers, but also:

- how users authenticate;
- how users authenticate to internal web applications;
- who may access servers through SSH;
- a limited set of important workstation settings;
- selected software packages;
- agent updates;
- basic machine inventory.

The product should still remain understandable in terms of:

```text
People
Groups
Computers
Applications
Policies
```

The administrator should still not need to understand:

```text
LDAP
Kerberos
PAM
NSS
OAuth flows
JWT internals
WebAuthn internals
certificate chains
configuration-management languages
```

---

# 2. Version 2 Scope Rule

Version 2 should add **common corporate administration functions**, not become a general-purpose management platform.

Every proposed Version 2 feature should meet all three tests:

1. A typical small or medium-sized organization is likely to need it.
2. It can be represented with a simple administration model.
3. It can be implemented without dramatically increasing operational complexity.

If a feature fails any test, defer it.

---

# 3. Version 2 Major Features

Version 2 should contain the following major additions:

1. Multi-factor authentication
2. Passkeys/WebAuthn
3. OpenID Connect application single sign-on
4. Central SSH public-key management
5. Simple software-installation policies
6. Simple system-setting policies
7. Automatic agent upgrades
8. Improved computer inventory
9. Password policy management
10. Service accounts/API credentials
11. Improved administrator roles
12. Policy simulation and explanation
13. Notifications and operational alerts

Each is described below.

---

# 4. Multi-Factor Authentication

Version 1 should have established reliable username/password authentication.

Version 2 should add optional multi-factor authentication.

Initially support:

- TOTP authenticator applications
- recovery codes

Examples of compatible authenticator applications include any standard TOTP application.

The administrator should see simple policy choices such as:

```text
Require MFA for:
    [ ] Everyone
    [x] Administrators
    [ ] Remote application login
    [ ] Selected groups
```

Do not expose cryptographic implementation details.

---

## 4.1 User Enrollment

A user should be able to enroll MFA through a simple self-service page.

Example:

```text
Protect Your Account

1. Scan this QR code with your authenticator.
2. Enter the six-digit code.
3. Save your recovery codes.
```

The administrator should be able to:

- determine whether MFA is required;
- see whether a user has enrolled;
- reset MFA;
- invalidate recovery codes.

Administrators should not be able to retrieve the user's TOTP secret after enrollment.

---

## 4.2 Recovery

Account recovery must be designed carefully.

Possible recovery methods:

- one-time recovery codes;
- administrator-assisted reset;
- later: passkey recovery.

Every recovery action should be audited.

The system must avoid creating a complicated help-desk process.

---

# 5. Passkeys / WebAuthn

Version 2 should support passkeys as a preferred modern authentication mechanism.

Users should be able to register:

- hardware security keys;
- platform authenticators;
- passkeys stored by supported devices.

The user-facing concept should simply be:

```text
Sign in with a passkey
```

not:

```text
Perform a WebAuthn assertion using FIDO2 credentials.
```

---

## 5.1 Passkey Policy

Administrators should be able to choose:

```text
Authentication policy:

(x) Password allowed
( ) Password + MFA required
( ) Passkey preferred
( ) Passkey required
```

It should also be possible to apply authentication policy to groups.

Example:

```text
Administrators:
    Passkey or password + MFA required

Employees:
    Password allowed
```

---

# 6. Application Single Sign-On

Version 2 should allow internal and third-party web applications to use the central identity system.

The first supported standard should be:

**OpenID Connect (OIDC)**

Do not begin with SAML unless a real customer requires it.

OIDC is sufficient for modern applications and is significantly simpler to support cleanly.

---

# 7. Applications

Add a new top-level administration object:

```text
Applications
```

An administrator should be able to create an application such as:

```text
Name:
    Accounting System

Login URL:
    https://accounting.example.com

Allowed users:
    Accounting

Protocol:
    OpenID Connect
```

The system generates the required application credentials.

---

## 7.1 Application Access

Application authorization should use the same groups already used for computer access.

Example:

```text
Accounting
    may use
Accounting System
```

Another:

```text
All Employees
    may use
Company Wiki
```

Avoid creating a second unrelated permission model.

---

## 7.2 User Experience

A user visits an internal application.

The application redirects the user to the central identity server.

The user authenticates.

The server confirms identity and group information.

The application receives the authenticated identity.

Conceptually:

```text
Browser
   |
   v
Internal Application
   |
   v
Central Identity Server
   |
   v
Authenticate User
   |
   v
Return Identity
```

Users should not need another password for every internal application.

---

# 8. User Portal

Version 2 should introduce a simple user-facing portal separate from the administrator console.

Possible URL:

```text
https://identity.example.com
```

The user portal should allow an ordinary employee to:

- change password;
- register MFA;
- register passkeys;
- manage recovery codes;
- view their authorized applications;
- launch authorized applications;
- view their registered SSH keys;
- add/remove SSH keys if permitted;
- view their own recent login activity.

The user portal should remain deliberately small.

---

# 9. Central SSH Public-Key Management

SSH access is a major part of Linux administration.

Version 2 should allow users to register SSH public keys centrally.

Each user may have multiple keys.

Example:

```text
Blake

SSH Keys

Laptop
SHA256:...

Desktop
SHA256:...

YubiKey
SHA256:...
```

The server stores only public keys.

---

## 9.1 SSH Authorization

Existing access rules should determine whether a user may SSH into a computer.

Example:

```text
Developers
    may SSH to
Development Servers
```

The local agent should make authorized public keys available to `sshd`.

There should be no need to manually copy `authorized_keys` files between machines.

---

## 9.2 Key Revocation

Removing an SSH key centrally should cause it to stop working on managed computers after policy refresh.

The administrator should be able to disable all SSH access for a user without disabling the user's ordinary desktop login.

---

# 10. Expand the Permission Model Carefully

Version 1 may contain permissions such as:

```text
Login
Sudo
```

Version 2 can expand this to:

```text
Desktop/console login
SSH login
Sudo
Application access
```

Avoid creating a completely generic ACL engine.

The permission vocabulary should remain explicit and small.

---

# 11. Simple Computer Policies

Version 2 should introduce:

```text
Policies
```

However, these policies must **not** become a general-purpose configuration language.

Policies should be composed from a fixed catalog of supported settings.

The administrator should select understandable options from the web UI.

---

# 12. Initial Policy Categories

Version 2 should initially support only high-value policies.

Recommended categories:

## Security

- screen-lock timeout
- require screen lock
- automatic security updates
- disable guest login
- password authentication permitted for SSH
- root SSH login permitted
- firewall enabled

## User Experience

- default browser
- selected desktop settings where practical

## System

- timezone
- NTP enabled
- hostname rules
- approved package repositories where appropriate

## Software

- required packages
- prohibited packages

Do not attempt to control every possible Linux configuration option.

---

# 13. Policy Assignment

Policies should be assigned to:

- all computers;
- computer groups;
- individual computers where necessary.

Example:

```text
Policy:
    Standard Workstation Security

Applies to:
    All Workstations
```

Another:

```text
Policy:
    Developer Tools

Applies to:
    Developer Workstations
```

---

# 14. Policy Inheritance

Keep policy inheritance extremely simple.

Recommended precedence:

```text
Organization defaults
        |
Computer Group policies
        |
Individual Computer policy
```

When a setting conflicts, the more specific assignment wins.

The web interface must show the effective result.

---

# 15. Effective Policy View

For any computer, the administrator should be able to click:

```text
Effective Policy
```

and see:

```text
Screen lock:
    15 minutes
    from Standard Security

Automatic security updates:
    Enabled
    from Organization Default

Required software:
    git
    java-21-openjdk
    from Developer Tools

SSH root login:
    Disabled
    from Standard Server Security
```

The administrator should never need to manually calculate inherited policy.

---

# 16. Policy Simulation

Before assigning a policy, the administrator should be able to preview its effect.

Example:

```text
This policy will affect 37 computers.

Changes:

31 computers:
    No changes required

6 computers:
    Install firefox
    Enable automatic security updates

0 computers:
    Conflicting settings
```

This is an important safety feature.

---

# 17. Policy Rollback

Where technically practical, the agent should know the previous managed value.

If an administrator removes a policy, the agent should either:

1. restore the previous known value; or
2. restore a documented default.

The behavior must be predictable.

Avoid policies that cannot be safely reversed unless their behavior is made explicit.

---

# 18. Software Installation Policy

Version 2 should support simple package management.

Example:

```text
Developer Workstations

Required software:
    git
    openjdk-21
    gcc
```

The agent should use the operating system's normal package manager.

For the initial supported distributions:

```text
apt
```

or, if Fedora is supported:

```text
dnf
```

The administrator should work with logical software names wherever practical.

---

# 19. Required Software

A policy can say:

```text
Required:
    LibreOffice
    Firefox
```

The agent ensures the packages are installed.

If a user removes a required package, the agent may reinstall it at the next policy application.

---

# 20. Prohibited Software

Use this feature conservatively.

Example:

```text
Prohibited:
    telnet
```

Before removing a package, the server should warn about dependency consequences if they can be determined.

Version 2 may initially support only a safe subset of package-removal operations.

---

# 21. No Arbitrary Shell Commands

Version 2 should deliberately **not** provide a policy such as:

```text
Run this shell script on every computer.
```

That single feature would begin turning the system into a general configuration-management and remote-command platform.

It would substantially increase:

- complexity;
- security exposure;
- testing requirements;
- risk of destroying managed computers.

If advanced administrators need arbitrary automation, they can use Ansible or another specialized tool.

---

# 22. Computer Inventory

Version 1 should report basic machine information.

Version 2 should expand inventory modestly.

Recommended inventory:

- hostname
- operating system
- OS version
- kernel version
- architecture
- CPU model
- CPU count
- memory
- storage size
- free storage
- primary IP addresses
- agent version
- last boot
- last check-in
- installed package summary
- security-update status

Avoid hardware-management detail that does not help normal administration.

---

# 23. Inventory Search

Administrators should be able to search questions such as:

```text
Show computers running Ubuntu 24.04
```

```text
Show computers with less than 10 GB free
```

```text
Show computers with outdated agents
```

```text
Show computers not seen in 7 days
```

Use ordinary filters in the web UI.

A special query language is unnecessary.

---

# 24. Computer Compliance

Version 2 should distinguish between:

```text
Online
Offline
Compliant
Needs Attention
```

Examples of non-compliance:

- required package missing;
- security updates disabled;
- agent out of date;
- policy application failed;
- disk nearly full.

The dashboard should emphasize exceptions rather than produce large amounts of noise.

---

# 25. Agent Automatic Updates

By Version 2 there may be enough managed computers that manually upgrading every agent becomes undesirable.

The server should be able to coordinate agent upgrades.

Administrator choices:

```text
Agent updates:

(x) Install automatically
( ) Notify me first
```

Optionally support a staged rollout:

```text
First:
    Test Computers

Then:
    All Computers
```

---

# 26. Safe Agent Upgrade

An agent upgrade must never break login.

Recommended process:

1. download new package;
2. verify package signature;
3. verify compatibility;
4. preserve current configuration;
5. install;
6. restart agent;
7. perform self-test;
8. report result;
9. retain rollback path where practical.

If the new agent cannot start, the local emergency administrator must still be able to log in.

---

# 27. Server/Agent Compatibility

Define explicit compatibility rules.

For example:

```text
Server 2.x supports:
    Agent 1.latest
    Agent 2.x
```

A server upgrade should not require all clients to upgrade immediately.

The administration console should clearly identify agents approaching unsupported versions.

---

# 28. Password Policy Management

Version 2 should add organization-level password rules.

Keep these simple.

Possible settings:

```text
Minimum password length: 14
Prevent known-compromised passwords: Yes
Password expiration: Never
Allow administrator reset: Yes
```

Avoid old-fashioned complexity requirements such as:

```text
must contain:
    one uppercase
    one lowercase
    one digit
    one punctuation mark
```

unless customers specifically require them.

Long passwords and compromised-password detection are preferable to arbitrary composition rules.

---

# 29. Authentication Policy

Provide a single understandable policy screen.

Example:

```text
Authentication

Employees:
    Password permitted
    MFA optional

Administrators:
    MFA required

Remote application access:
    MFA required

Passkeys:
    Enabled
```

The administrator should be able to understand the organization's authentication requirements on one screen.

---

# 30. Administrator Roles

Version 1 may have a simple administrator/non-administrator distinction.

Version 2 should support a small number of predefined administrative roles.

Recommended roles:

```text
System Administrator
User Administrator
Computer Administrator
Auditor
```

### System Administrator

Full control.

### User Administrator

Can:

- create users;
- disable users;
- manage groups;
- reset authentication.

Cannot:

- modify server settings;
- modify system administrators.

### Computer Administrator

Can:

- enroll computers;
- assign computer groups;
- manage computer policies;
- view machine status.

### Auditor

Read-only access to:

- users;
- computers;
- policies;
- audit events.

Do not create a general permission editor in Version 2.

Predefined roles are easier to understand and safer.

---

# 31. Service Accounts

Version 2 should support identities used by software rather than people.

Examples:

```text
backup-service
reporting-service
deployment-service
```

Service accounts:

- cannot perform interactive desktop login by default;
- have explicit purpose;
- can have API credentials;
- can be disabled centrally;
- have expiration options;
- are clearly identified as non-human identities.

---

# 32. API Credentials

Applications and automation may need API access.

Version 2 should support scoped API credentials.

Example:

```text
Name:
    Inventory Export

Permissions:
    Read computer inventory

Expires:
    2027-01-01
```

Credentials should be shown only once at creation.

The stored form should not permit recovery of the original secret where avoidable.

---

# 33. Application/API Audit

Version 2 audit events should add:

- MFA enrolled
- MFA removed
- passkey registered
- passkey removed
- application created
- application login
- SSH key added
- SSH key removed
- policy created
- policy changed
- policy assigned
- policy application succeeded
- policy application failed
- software installed by policy
- agent upgraded
- API credential created
- API credential revoked

---

# 34. Notifications

Version 2 should notify administrators only about actionable issues.

Examples:

```text
12 computers have not checked in for 7 days.

3 computers failed to apply Standard Security policy.

5 computers are running an unsupported agent version.

Last server backup failed.
```

Avoid constant informational notifications.

---

# 35. Notification Delivery

Initially support:

- administration dashboard
- email

Do not build a complex notification framework.

Later integrations may include:

- Slack
- Teams
- webhook

only if there is demand.

---

# 36. Self-Service Password Reset

Version 2 should support self-service password changes.

Password reset without administrator intervention may use:

- verified email;
- passkey;
- MFA credential;
- recovery codes.

Recovery security must be at least as strong as the account authentication being recovered.

An administrator-assisted reset should remain available.

All resets should be audited.

---

# 37. Session Management

Users should be able to see active central web sessions.

Example:

```text
Your Sessions

Firefox - Blake Laptop
Franklin, TN
Active now

Chrome - Office Desktop
Last used 2 hours ago
```

Users should be able to revoke sessions.

Administrators should be able to invalidate all web sessions for a user when disabling or responding to compromise.

---

# 38. Device Trust Should Remain Simple

Version 2 should not introduce complicated adaptive trust scoring.

A machine should simply be:

```text
Enrolled
Disabled
Removed
```

Optional policy may distinguish:

```text
Managed computer
Unmanaged browser/device
```

For example:

```text
Payroll application:
    Managed computers only
```

This should be implemented only if it can remain understandable.

---

# 39. Server Installation Must Remain Simple

Version 2 must not make server installation harder than Version 1.

The target should remain essentially:

```bash
sudo apt install tuxdom-server
sudo tuxdom init
```

or an equivalent installer.

All new Version 2 services should be integrated into the same deployment.

Do not require administrators to independently install:

- a separate OIDC server;
- a separate policy server;
- a separate MFA server;
- a separate inventory server;
- a separate package-management server.

Internally modular code is good.

Operationally, it should still look like **one product**.

---

# 40. Administration UI

Version 2 top-level navigation might become:

```text
Dashboard
Users
Groups
Computers
Computer Groups
Applications
Policies
Access
Audit
Settings
```

Do not add separate menus for every implementation subsystem.

---

# 41. Dashboard Changes

The dashboard should emphasize exceptions:

```text
Users
    148 active
    2 disabled today

Computers
    73 managed
    69 healthy
    4 need attention

Security
    3 administrators without passkeys
    1 failed policy rollout

Updates
    5 computers need agent upgrade

Backup
    Last successful: 6 hours ago
```

The administrator should be able to understand overall health within seconds.

---

# 42. Version 2 Data Model Additions

Likely additions include:

```text
mfa_credential
recovery_code
passkey_credential

application
application_secret
application_access_rule

ssh_public_key

policy
policy_setting
policy_assignment
policy_result

computer_inventory
computer_package

service_account
api_credential

admin_role
admin_role_assignment

notification
user_session
```

Do not generalize these prematurely into a universal entity/attribute/value system.

A clear relational schema is preferable.

---

# 43. Policy Protocol

The agent should receive a normalized effective policy rather than reconstructing inheritance itself.

For example:

```json
{
  "policyVersion": 184,
  "screenLockMinutes": 15,
  "automaticSecurityUpdates": true,
  "sshRootLogin": false,
  "requiredPackages": [
    "git",
    "openjdk-21"
  ]
}
```

The server should determine the final effective policy.

This keeps client behavior simple and makes policy decisions easier to audit.

---

# 44. Policy Versioning

Every generated effective policy should have a version.

The agent reports:

```text
Current policy version:
    184

Applied successfully:
    Yes
```

When a policy changes:

```text
Server policy version:
    185

Agent:
    fetch
    validate
    apply
    report
```

This makes troubleshooting substantially easier.

---

# 45. Policy Application Must Be Transactional Where Practical

Where possible:

1. validate desired changes;
2. preserve current managed values;
3. apply changes;
4. verify result;
5. report success;
6. roll back on failure.

For operations that cannot be transactional, clearly define partial-failure behavior.

---

# 46. Development Phases

## Phase 0 - Version 1 Hardening Review

Before beginning Version 2:

- review V1 operational problems;
- review support incidents;
- review security findings;
- simplify anything administrators found confusing;
- fix architectural problems before adding features.

**Exit criterion:**

Version 1 is boring to operate.

That is a feature.

---

## Phase 1 - MFA and Passkeys

Implement:

- TOTP
- recovery codes
- passkeys/WebAuthn
- authentication policy
- user self-service enrollment
- administrator reset
- audit events

**Exit criterion:**

Administrators can require strong authentication without manually configuring external identity software.

---

## Phase 2 - User Portal

Implement:

- personal profile
- password change
- MFA management
- passkey management
- recovery-code management
- login history
- session revocation

**Exit criterion:**

Most routine credential administration can be performed by users themselves.

---

## Phase 3 - OpenID Connect SSO

Implement:

- OIDC authorization server
- application registration
- client credentials
- application access rules
- application launcher
- session management
- group/claim mapping

**Exit criterion:**

A modern internal web application can delegate login completely to the central server.

---

## Phase 4 - SSH Management

Implement:

- SSH public-key registration
- key revocation
- SSH access permission
- local agent integration
- audit events

**Exit criterion:**

An administrator can grant or revoke developer SSH access centrally without editing `authorized_keys`.

---

## Phase 5 - Policy Engine

Implement:

- policy definitions
- fixed setting catalog
- computer/group assignments
- inheritance
- effective-policy calculation
- policy versioning
- agent policy retrieval
- compliance reporting

Begin with only a few settings.

**Exit criterion:**

The administrator can centrally enforce one security setting across a group of computers.

---

## Phase 6 - Software Policy

Implement:

- required packages
- package-state reporting
- controlled removal where safe
- package-operation auditing
- failure handling

**Exit criterion:**

Adding `git` to Developer Workstations causes it to appear automatically on those machines without arbitrary scripts.

---

## Phase 7 - Inventory and Compliance

Implement:

- hardware/OS inventory
- package summary
- free-space monitoring
- security-update status
- compliance state
- search/filtering

**Exit criterion:**

The administrator can quickly identify unhealthy or outdated managed computers.

---

## Phase 8 - Agent Upgrades

Implement:

- signed agent packages
- update policy
- staged rollout
- compatibility checks
- health verification
- failure reporting

**Exit criterion:**

An organization can upgrade dozens or hundreds of clients without visiting each machine.

---

## Phase 9 - Administrative Roles and Service Accounts

Implement:

- predefined administrator roles
- service accounts
- scoped API credentials
- expiration/revocation
- auditing

**Exit criterion:**

Routine user administration can be delegated without giving full system control.

---

## Phase 10 - Operational Polish

Implement:

- alerts
- email notifications
- policy simulation
- policy explanation
- improved diagnostics
- improved upgrade reporting
- documentation
- security review

**Exit criterion:**

Version 2 remains as understandable to operate as Version 1 despite having substantially more capability.

---

# 47. Version 2 Acceptance Demonstration

Version 2 should not be considered complete until the following scenario works cleanly.

## Identity

1. Create Mary.
2. Require MFA for Mary's group.
3. Mary enrolls TOTP.
4. Mary registers a passkey.
5. Mary can authenticate with the configured policy.

## Application SSO

6. Administrator registers an internal web application.
7. Administrator grants Accounting access.
8. Mary belongs to Accounting.
9. Mary opens the application.
10. Mary is authenticated by the central server without creating another application password.

## SSH

11. Bob registers his SSH public key.
12. Bob belongs to Developers.
13. Developers are permitted to SSH into Development Servers.
14. Bob can SSH into a development server.
15. Administrator revokes Bob's key.
16. Bob can no longer use that key after policy synchronization.

## Policies

17. Administrator creates Standard Workstation Security.
18. It requires a 15-minute screen lock and security updates.
19. Policy is assigned to All Workstations.
20. Machines apply the policy and report compliance.

## Software

21. Administrator adds Git to Developer Workstations.
22. Git is installed automatically.
23. Removing the policy produces documented and predictable behavior.

## Inventory

24. Administrator identifies machines with low disk space.
25. Administrator identifies machines running an old agent.

## Agent Updates

26. Administrator approves a new agent version.
27. Test Computers update first.
28. Administrator verifies success.
29. Remaining computers update.

## Delegation

30. Alice is made User Administrator.
31. Alice can create and disable ordinary users.
32. Alice cannot change server-wide security configuration.

## Audit

33. All important actions above appear clearly in the audit log.

If these tasks are simple enough for a competent administrator who is not an identity specialist, Version 2 has succeeded.

---

# 48. Features Explicitly Deferred Beyond Version 2

Do not allow Version 2 to expand into these areas:

- Windows domain membership
- Active Directory protocol compatibility
- Active Directory trust relationships
- LDAP server compatibility unless demanded
- SAML unless demanded
- general-purpose remote shell
- arbitrary scripts
- arbitrary configuration files
- full patch management
- full MDM
- remote desktop
- application deployment outside package management
- software licensing
- help-desk ticketing
- network-device administration
- printers
- VPN management
- enterprise certificate-authority management
- multiple writable identity servers
- multi-master replication
- complex approval workflows

These may be evaluated later individually.

---

# 49. What Version 2 Should Feel Like

An administrator should experience the product as:

```text
Create people.
Put them in groups.
Join computers.
Create policies.
Assign policies.
Register applications.
Everything else happens automatically.
```

The administrator should not experience it as:

```text
Build an identity-management infrastructure.
Configure authentication protocols.
Manage certificate authorities.
Write configuration-management scripts.
Debug Linux security subsystems.
```

That distinction remains the most important product requirement.

---

# 50. Version 2 Success Metric

Version 1 proves:

> Centralized Linux identity and access can be simple.

Version 2 should prove:

> A useful corporate Linux environment can be centrally administered without requiring a full-time identity or workstation-management specialist.

The success of Version 2 should not be measured by the number of Microsoft Active Directory features reproduced.

It should be measured by how much routine corporate administration can be performed safely from one simple web interface.

---

# 51. Recommended Version 2 Boundary

A strong Version 2 boundary is:

```text
Identity
Authentication
SSO
SSH access
Basic machine policy
Basic software policy
Inventory
Agent lifecycle
```

Stop there.

Do not add arbitrary command execution.

Do not add a generic policy language.

Do not add Windows compatibility.

Do not add distributed domain controllers.

Those exclusions are what keep Version 2 a practical project rather than an open-ended enterprise infrastructure platform.
