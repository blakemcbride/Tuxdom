# Tuxdom
## Development Plan

**Working description:** Domain services for Linux — central identity, access, and computer administration for Linux desktops and servers.

**Primary goal:** Provide the most important corporate benefits of Microsoft Active Directory without reproducing Active Directory's complexity or requiring administrators to understand LDAP, Kerberos, DNS, certificate authorities, or Linux authentication internals.

**Core principle:** The system may be technically sophisticated internally, but it must be simple to install, simple to understand, and simple to operate.

---

# 1. Product Vision

The product should allow a small or medium-sized organization to install one central server and then manage users, groups, computers, and access from a web browser.

An administrator should be able to:

1. Install the central server with one command or installer.
2. Open a web page and create the organization administrator.
3. Create users and groups.
4. Install a small agent on a Linux computer.
5. Join that computer to the organization with one command or enrollment code.
6. Specify which users or groups may log into which computers.
7. Disable a user centrally and prevent future logins throughout the organization.
8. Grant selected users administrative (`sudo`) access.
9. See which computers are online and when they last contacted the server.
10. Review an audit trail showing important security and administrative activity.

The administrator should not have to configure LDAP, Kerberos, PAM, NSS, TLS certificates, DNS records, databases, or configuration files manually.

---

# 2. What This Project Is Not

This should **not** attempt to clone Microsoft Active Directory.

In particular, the initial system should not attempt to provide:

- Active Directory protocol compatibility
- Windows domain membership
- Windows Group Policy compatibility
- LDAP compatibility unless later required
- Kerberos compatibility unless later required
- Active Directory forests
- Domain trusts
- Multiple domain controllers
- Multi-master replication
- Exchange integration
- Complex public-key infrastructure management
- General-purpose configuration management
- General-purpose software deployment
- Support for every Linux distribution
- Enterprise federation between independent organizations

These features can turn a manageable product into a very large infrastructure project.

The objective is to reproduce the **useful administrative outcome**, not Microsoft's implementation.

---

# 3. Design Principles

## 3.1 Installation Must Be Extremely Simple

The target installation experience should be similar to:

```bash
sudo apt install tuxdom-server
sudo tuxdom init
```

The initialization process should ask only for information an ordinary administrator understands:

```text
Organization name: Acme Manufacturing
Administrator name: Blake
Administrator email: blake@example.com
Administrator password: ********
```

The installer should then:

- create or initialize the database;
- generate all required cryptographic keys;
- configure the server;
- configure HTTPS;
- create the first administrator;
- start the required services;
- enable them at boot; and
- display the administration URL.

Example:

```text
Installation complete.

Administration console:
    https://server.example.com:8443

Organization:
    Acme Manufacturing
```

No manual editing of configuration files should be required for a normal installation.

---

## 3.2 Operation Must Be Web-Based

Normal administration should occur through a web application.

The administrator should rarely need the command line after installation.

The web interface should expose ordinary business concepts:

- Users
- Groups
- Computers
- Computer Groups
- Access Rules
- Administrators
- Audit Log
- System Status

Avoid exposing implementation concepts unless they are absolutely necessary.

For example, the administrator should see:

> Developers may log into Development Computers.

rather than:

> Configure PAM access control rule 42 with NSS group mapping.

---

## 3.3 Use One Authoritative Server Initially

Version 1 should have one authoritative server.

```text
                     Central Server
                  +-------------------+
                  | Users             |
                  | Groups            |
                  | Computers         |
                  | Access Rules      |
                  | Authentication    |
                  | Audit             |
                  +---------+---------+
                            |
                          HTTPS
                            |
            +---------------+---------------+
            |               |               |
         Agent           Agent           Agent
       Computer A      Computer B      Computer C
```

This dramatically reduces complexity.

High availability, replication, and multiple servers should be considered only after the basic system is proven and there is demonstrated demand.

---

## 3.4 Use Standard Security Components

Do not invent cryptographic algorithms or password protocols.

Use mature implementations for:

- TLS
- password hashing
- random-number generation
- passkeys/WebAuthn
- TOTP
- token signing
- certificate verification

The project's innovation should be in simple administration and integration, not cryptography.

---

## 3.5 Secure by Default

A new installation should have safe defaults.

Examples:

- HTTPS enabled automatically
- no default passwords
- administrator account required during setup
- least-privilege access
- ordinary users cannot administer machines by default
- audit logging enabled
- enrollment codes expire
- machine credentials are unique
- API tokens are short-lived where practical
- secrets are never stored in plaintext
- sensitive operations require re-authentication where appropriate

---

## 3.6 Avoid Feature Creep

Every proposed feature should be evaluated with this question:

> Is this necessary to provide centralized organizational control of users and computers?

If not, defer it.

The project's success depends as much on what it refuses to implement as on what it implements.

---

# 4. Version 1 Scope

Version 1 should prove one complete use case:

> Install a server, create users, join Linux computers, centrally determine who may log into each computer, centrally grant administrative privileges, and centrally disable access.

That alone would be useful.

---

# 5. Version 1 Server Features

## 5.1 Organizations

Initially, one server installation may manage one organization.

Store:

- organization name
- organization ID
- basic settings
- security settings

Multi-organization hosting can be added later if needed.

---

## 5.2 Users

Each user should have:

- unique internal ID
- username
- display name
- email address
- enabled/disabled status
- authentication credentials
- group memberships
- administrator status where applicable
- created date
- modified date
- last successful authentication
- optional expiration date

Basic operations:

- create
- edit
- enable
- disable
- delete or archive
- reset credentials
- add/remove group membership

Disabling a user must immediately prevent new online authentications.

---

## 5.3 Groups

Groups provide the primary way to administer access.

Examples:

- All Employees
- Accounting
- Developers
- Managers
- Linux Administrators

Operations:

- create group
- rename group
- add users
- remove users
- disable/archive group

Permissions should normally be assigned to groups rather than individual users.

---

## 5.4 Computers

Each enrolled computer should have:

- unique machine ID
- hostname
- display name
- operating-system information
- agent version
- machine credential/public key
- enrollment date
- last check-in time
- last known IP address
- enabled/disabled state
- computer-group memberships
- basic health/status information

The server must be able to disable a computer centrally.

---

## 5.5 Computer Groups

Computer groups simplify administration.

Examples:

- All Computers
- Accounting Computers
- Developer Workstations
- Servers
- Laptops

A computer may belong to multiple groups.

---

## 5.6 Access Rules

Access rules determine who may log into which machines.

A rule should conceptually contain:

```text
Users or Groups
        +
Computers or Computer Groups
        +
Permission
```

Example:

```text
Developers
    may log in to
Developer Workstations
```

Another:

```text
Linux Administrators
    may use sudo on
All Computers
```

Version 1 should support at least:

- Login allowed
- Login denied
- Sudo allowed

The UI should make the resulting rules easy to understand.

---

## 5.7 Authentication

Initial authentication should support:

- username/password

Architecture should allow later addition of:

- TOTP MFA
- passkeys/WebAuthn
- external OpenID Connect providers
- smart cards if future customers require them

Password storage must use an established modern password hashing implementation.

The server should never need to recover a user's plaintext password.

---

## 5.8 Machine Enrollment

Enrollment must be simple.

Possible workflow:

### On the server

Administrator clicks:

> Add Computer

The system produces a short-lived enrollment code:

```text
7KR4-JM29
```

### On the computer

```bash
sudo tuxdom join server.example.com
```

The client asks:

```text
Enrollment code: 7KR4-JM29
```

The agent then:

1. contacts the server over HTTPS;
2. validates the server;
3. presents the enrollment code;
4. creates a machine key pair;
5. sends the public identity to the server;
6. receives its permanent machine ID and credentials;
7. installs/configures local authentication integration;
8. starts the background agent; and
9. reports success.

Example:

```text
Computer successfully joined to Acme Manufacturing.

Machine:
    accounting-03

Central authentication is now enabled.
```

No certificate creation or PAM editing should be required by the administrator.

---

# 6. Version 1 Client/Agent

Each managed computer runs one service.

Example name:

```text
tuxdom-agent
```

Its responsibilities should remain carefully bounded.

---

## 6.1 Agent Responsibilities

The agent should:

- maintain the machine's identity;
- communicate securely with the central server;
- authenticate users;
- retrieve authorization information;
- maintain an offline login cache;
- enforce login permissions;
- enforce centrally granted sudo permissions;
- report machine status;
- report agent version;
- send security/audit events;
- periodically refresh cached policy.

The agent should **not** become a general-purpose remote administration framework in Version 1.

---

# 7. Linux Login Integration

Linux desktop and console login should integrate through the operating system's standard authentication facilities.

The user experience must remain normal:

```text
Username: mary
Password: ********
```

The login subsystem should ask the local agent to authenticate the user.

Conceptually:

```text
Login Screen
     |
     v
Linux Authentication Layer
     |
     v
tuxdom-agent
     |
     +---- Server available ----> Central Server
     |
     +---- Server unavailable --> Local encrypted cache
```

The implementation should isolate Linux-specific details inside the client package so the server does not need to understand distribution-specific authentication mechanisms.

---

# 8. Offline Login

Offline login is essential for laptops.

A user who has successfully logged into a computer before should be able to log in when:

- traveling;
- disconnected from the network;
- the central server is temporarily unavailable.

The local agent should cache only the minimum information necessary.

Offline authentication should have configurable limits.

Possible defaults:

- user must previously have logged in successfully online;
- cache expires after a configurable number of days;
- disabled users are rejected as soon as the machine reconnects and learns their new status;
- cached access applies only to that computer;
- cached secrets are strongly protected.

The administrator should see that a machine may contain cached credentials.

---

# 9. Local User Environment

When a centrally managed user first logs into a machine, the system should automatically establish the required local environment.

This may include:

- home directory creation
- correct ownership
- local UID/GID mapping
- default shell
- default groups where needed

This process must be deterministic.

A central user must have a stable identity across computers.

The UID/GID strategy should be decided early because changing it later could be disruptive.

---

# 10. Sudo Administration

Version 1 should support centralized administrative rights.

Example policy:

```text
Linux Administrators
    may use sudo on
All Computers
```

Another:

```text
Developers
    may use sudo on
Developer Workstations
```

The agent should maintain the required local sudo configuration automatically.

Administrators should never need to manually copy sudoers files between computers.

---

# 11. Web Administration Console

The UI should be intentionally small.

Main navigation:

```text
Dashboard
Users
Groups
Computers
Computer Groups
Access
Audit
Settings
```

---

## 11.1 Dashboard

Show:

- number of active users
- number of computers
- computers online
- computers not seen recently
- recent failed login attempts
- recent administrative changes
- agent versions requiring upgrade

Avoid dashboards full of rarely useful statistics.

---

## 11.2 Users Screen

Provide:

- search
- create user
- edit user
- enable/disable
- group membership
- access summary
- recent authentication activity

A user page should answer:

> Who is this person and what can this person access?

---

## 11.3 Computers Screen

Provide:

- search
- hostname
- description
- online/offline state
- last check-in
- operating system
- agent version
- group membership
- authorized users/groups

A computer page should answer:

> What is this computer and who can use it?

---

## 11.4 Access Screen

The administrator should be able to create rules in ordinary language.

Example UI:

```text
Allow [Developers]
to [Log in]
to [Developer Workstations]
```

and:

```text
Allow [Linux Administrators]
to [Use sudo]
on [All Computers]
```

The system should display a human-readable explanation of each rule.

---

# 12. Audit Trail

Security-relevant activity should be recorded centrally.

Examples:

- user created
- user disabled
- group membership changed
- computer enrolled
- computer disabled
- access policy changed
- administrator created
- successful login
- failed login
- sudo policy changed
- enrollment code generated
- enrollment code used

Each event should include:

- timestamp
- event type
- actor
- affected user/computer/group
- originating computer/IP where appropriate
- result
- relevant details

Audit data should be searchable.

---

# 13. Server API

The web application and agents should communicate with the server through a clean, versioned HTTPS API.

For example:

```text
/api/v1/...
```

The API should handle:

- authentication
- machine enrollment
- user authentication
- authorization queries
- policy retrieval
- machine status
- audit events
- administrative CRUD operations

Do not expose the database directly.

Do not require clients to understand database schema.

---

# 14. Server Architecture

A simple architecture is preferable.

```text
+--------------------------------------------------+
|                  Central Server                  |
|                                                  |
|  +---------------- Web Administration --------+  |
|  |                                            |  |
|  +--------------------+-----------------------+  |
|                       |                          |
|  +--------------------v-----------------------+  |
|  |               Application/API              |  |
|  |                                            |  |
|  | Users                                      |  |
|  | Groups                                     |  |
|  | Machines                                   |  |
|  | Authentication                             |  |
|  | Authorization                              |  |
|  | Audit                                      |  |
|  +--------------------+-----------------------+  |
|                       |                          |
|  +--------------------v-----------------------+  |
|  |                 Database                   |  |
|  +--------------------------------------------+  |
+--------------------------------------------------+
```

Avoid unnecessary microservices.

A single server application is easier to:

- install;
- configure;
- test;
- back up;
- diagnose;
- upgrade.

Internal modularity is desirable, but deployment should remain simple.

---

# 15. Database

A relational database is appropriate.

PostgreSQL would be a reasonable choice if the goal is a robust server installation.

A small installation should not require a separate DBA.

The installer should automatically:

- install or verify PostgreSQL;
- create the database;
- create database credentials;
- run schema migrations;
- configure backups where practical.

The database should be treated as an internal implementation detail.

---

# 16. Initial Data Model

A possible minimum schema includes:

```text
organization
user
group
user_group

computer
computer_group
computer_group_member

access_rule
access_rule_user
access_rule_group
access_rule_computer
access_rule_computer_group

credential
machine_credential

login_cache_metadata

audit_event
system_setting
enrollment_code
```

Actual schema design should favor simplicity and referential integrity.

Avoid prematurely generalizing the authorization model into an abstract framework capable of describing every possible permission.

---

# 17. Communication Model

All communication between agents and the server should use HTTPS.

Each enrolled machine should have its own cryptographic identity.

The server should be able to revoke a machine without affecting other machines.

The normal agent loop might be:

```text
Every few minutes:

    authenticate machine
    send machine status
    obtain changed policy
    update local cache
    send queued audit events
```

Authentication requests should occur immediately when needed rather than waiting for the periodic check-in.

---

# 18. Certificate and TLS Strategy

TLS must be automatic from the administrator's perspective.

Possible deployment cases:

## Public DNS available

Use an automated public certificate mechanism.

## Internal server only

Generate an internal server identity during installation and provide a safe way for joining clients to establish trust during enrollment.

Regardless of implementation, the administrator should not be expected to manually generate keys, certificate requests, certificate chains, or trust stores.

---

# 19. Installation Packaging

Initially support a deliberately limited platform.

Recommended first target:

- current Ubuntu LTS or Debian stable for the server;
- current Ubuntu LTS or Debian stable for clients.

Do not support every distribution initially.

Packages:

```text
tuxdom-server
tuxdom-client
```

The client package contains:

- agent
- login integration
- command-line enrollment tool
- service configuration

The server package contains:

- server application
- web administration interface
- installer/bootstrap utility
- database migration tools
- service configuration

---

# 20. Client Installation Experience

Target:

```bash
sudo apt install tuxdom-client
sudo tuxdom join server.example.com
```

The installer should determine and configure everything else.

Removal should also be simple:

```bash
sudo tuxdom leave
sudo apt remove tuxdom-client
```

Leaving the organization should cleanly restore the machine's previous local authentication configuration.

This must be tested carefully.

A failed installation must not make the machine impossible to log into.

---

# 21. Server Upgrade Experience

Upgrades should require no manual database or configuration work.

Target:

```bash
sudo apt upgrade
```

or:

```bash
sudo tuxdom upgrade
```

The upgrade process should:

1. back up critical data;
2. validate current state;
3. apply schema migrations;
4. install new software;
5. restart services;
6. verify health;
7. report success or clearly report failure.

Backward compatibility between server and agent versions should be explicitly defined.

Agents should not all have to be upgraded simultaneously.

---

# 22. Backup and Restore

Backup must be simple because the central server contains critical organizational identity data.

Target:

```bash
sudo tuxdom backup
```

Output:

```text
Backup created:
    /var/backups/tuxdom/2026-08-11.backup
```

Restore:

```bash
sudo tuxdom restore 2026-08-11.backup
```

A backup should contain everything necessary to rebuild the server.

The web interface should also expose backup status.

Automatic scheduled backups should be supported.

---

# 23. Diagnostics

One of the biggest operational problems with infrastructure software is determining why something is not working.

Provide:

```bash
tuxdom status
```

Example:

```text
Server:               OK
Database:             OK
HTTPS:                OK
Disk space:           OK
Last backup:          4 hours ago
Connected computers:  37
Server version:       1.2.0
```

Client:

```bash
tuxdom status
```

Example:

```text
Organization:         Acme Manufacturing
Server:               server.example.com
Server connection:    OK
Enrollment:           OK
Last policy update:   2 minutes ago
Offline cache:        OK
Agent version:        1.2.0
```

Diagnostics should explain problems in actionable language.

Bad:

```text
PAM error 7
```

Better:

```text
The computer could not contact the central server.
Offline login remains available for previously authenticated users.
```

---

# 24. Logging

Logs should be useful without requiring expert knowledge.

Server and client logs should have:

- clear timestamps
- severity
- component
- human-readable message
- optional structured details

Provide commands such as:

```bash
tuxdom logs
tuxdom logs --since 1h
tuxdom logs --user mary
```

The web interface should expose important operational errors.

---

# 25. Failure Design

The product must be designed around failures from the beginning.

Important cases:

- central server unavailable
- network unavailable
- DNS failure
- client clock incorrect
- expired/revoked machine identity
- corrupt local cache
- database unavailable
- disk full
- interrupted server upgrade
- interrupted client upgrade
- malformed policy
- user disabled while laptop is offline

For each failure, define:

1. expected behavior;
2. security implications;
3. administrator-visible error;
4. recovery procedure.

---

# 26. Safety Rule: Never Lock Out the Local Administrator

The client installer must preserve a recovery path.

A locally defined emergency administrator account should remain capable of logging into the machine even when:

- the domain server is unavailable;
- the agent fails;
- the client configuration is corrupt.

The software should prominently warn administrators not to remove the emergency local account.

Installation and removal tests must verify that a machine remains recoverable.

---

# 27. Security Model

Before coding substantial authentication functionality, create a written threat model.

At minimum consider:

- stolen passwords
- stolen laptops
- compromised client machines
- compromised administrator accounts
- replay attacks
- stolen enrollment codes
- machine impersonation
- server compromise
- database theft
- network interception
- brute-force authentication attempts
- malicious ordinary users
- malicious former employees

Define which threats Version 1 protects against and which remain outside its scope.

---

# 28. Development Phases

## Phase 0 - Architecture Prototype

Objective:

Prove that a centrally defined user can authenticate on a Linux client.

Build only:

- minimal server
- one test user
- minimal API
- client daemon
- Linux authentication integration
- successful online login

No polished UI is required.

**Exit criterion:**

A Linux machine with no pre-existing local account for `mary` allows Mary to log in using credentials stored on the central server.

---

## Phase 1 - Identity Core

Implement:

- users
- groups
- authentication
- server database
- administrator authentication
- basic audit trail
- basic web UI

**Exit criterion:**

Users and groups can be administered entirely through the browser.

---

## Phase 2 - Machine Enrollment

Implement:

- computer records
- enrollment codes
- machine keys
- `join`
- `leave`
- check-in
- computer status
- web computer administration

**Exit criterion:**

A newly installed Linux computer can join the organization with one command and appear automatically in the web console.

---

## Phase 3 - Central Login Authorization

Implement:

- computer groups
- access rules
- login authorization
- stable user identity mapping
- automatic home-directory creation

**Exit criterion:**

The administrator can allow Accounting users onto Accounting computers while preventing them from logging into Developer computers.

---

## Phase 4 - Offline Login

Implement:

- protected credential cache
- policy cache
- cache expiration
- offline authentication
- reconnect synchronization

**Exit criterion:**

A previously authenticated laptop user can log in while completely disconnected from the network.

---

## Phase 5 - Central Sudo Rights

Implement:

- sudo access rules
- automatic local enforcement
- audit events

**Exit criterion:**

Adding a user to the Linux Administrators group centrally grants appropriate sudo access without manually changing the workstation.

---

## Phase 6 - Operational Hardening

Implement:

- backup
- restore
- upgrade
- diagnostics
- health checks
- improved logging
- failure recovery
- rate limiting
- security hardening
- test automation

**Exit criterion:**

A non-developer can install, operate, back up, upgrade, diagnose, and restore the product using documented procedures.

---

## Phase 7 - Version 1 Release

Version 1 is complete when the following demonstration works cleanly.

1. Install server.
2. Create organization.
3. Create Mary and Bob.
4. Create Accounting and Developers groups.
5. Install agents on three fresh Linux computers.
6. Join all three computers.
7. Place two machines in Accounting Computers.
8. Place one in Developer Computers.
9. Allow Accounting users onto Accounting Computers.
10. Allow Developers onto Developer Computers.
11. Mary logs into an Accounting computer.
12. Mary is denied access to the Developer computer.
13. Mary logs into her laptop while the network is disconnected.
14. Administrator disables Mary.
15. Connected computers immediately deny new Mary logins.
16. Mary's laptop learns the disabled status after reconnecting.
17. Administrator grants Bob sudo rights.
18. Bob obtains those rights without local manual configuration.
19. Audit log clearly shows the important actions.

If this demonstration is simple and reliable, the project has succeeded.

---

# 29. Features for Later Versions

Only consider these after Version 1 is stable.

## Version 2 candidates

- TOTP MFA
- passkeys/WebAuthn
- OpenID Connect server
- basic application SSO
- SSH public-key management
- simple software-installation policy
- simple system-setting policy
- automatic agent upgrades
- richer machine inventory
- expiration policies
- password policy management
- API keys/service accounts

## Version 3 candidates

- additional Linux distributions
- macOS client
- redundant central server
- disaster-recovery replica
- external identity federation
- SAML if customers require it
- LDAP compatibility if customers require it
- richer configuration policy

## Features requiring very strong justification

- Windows domain compatibility
- Active Directory replication
- Active Directory trusts
- Group Policy compatibility
- Exchange compatibility
- general remote shell
- arbitrary command execution
- full configuration-management language
- multi-master server replication

---

# 30. Things That Should Probably Never Be Built

Some features are already solved well by other products and would substantially expand the security surface.

Avoid turning this project into:

- Ansible
- Puppet
- SCCM
- Intune
- an SSH replacement
- a remote desktop product
- a patch-management platform
- a help-desk system
- a complete MDM platform
- a general secrets vault

Integration with specialized products is usually preferable.

---

# 31. Suggested Technology Strategy

The architecture should prioritize maintainability over novelty.

Given a conventional server background, a sensible implementation could be:

### Server

- Java
- PostgreSQL
- embedded HTTP application/server or a straightforward Java web stack
- server-side REST/JSON API
- simple HTML/JavaScript administration UI

### Linux Agent

Two reasonable approaches should be evaluated:

1. Java agent plus a very small native Linux authentication module.
2. Native agent in a memory-safe systems language with a narrow interface to the server.

Do not choose a complicated technology merely because authentication software is traditionally complicated.

The agent should remain small and auditable.

### Shared protocol

- HTTPS
- JSON
- explicitly versioned API
- signed or otherwise strongly authenticated machine requests

The exact implementation language is less important than keeping the deployment model simple.

---

# 32. Source Repository Structure

One possible structure:

```text
tuxdom/
    server/
    agent/
    linux-auth/
    web/
    protocol/
    packaging/
    docs/
    tests/
```

Keep server and client versioning coordinated even if components are built independently.

---

# 33. Testing Strategy

This software affects login access, so automated testing is unusually important.

Tests should include:

## Unit tests

- authentication logic
- authorization rules
- group membership
- policy evaluation
- enrollment code handling
- credential expiration

## API tests

- all server endpoints
- invalid tokens
- revoked machines
- disabled users
- malformed requests

## Integration tests

Use disposable virtual machines or containers where appropriate to test:

- server installation
- client installation
- join
- login
- logout
- offline login
- sudo
- leave
- upgrade
- restore

## Destructive tests

Explicitly test:

- server removed while client is running
- database unavailable
- server certificate changed
- network disconnected during login
- update interrupted
- agent killed
- corrupted cache
- user disabled during active session
- machine disabled
- wrong system clock

---

# 34. Documentation Strategy

Documentation should be short and task-oriented.

The basic administrator guide should be understandable by a technically competent person who is **not** an identity-management specialist.

Core documents:

```text
Install the Server
Add Your First User
Join a Computer
Create a Group
Control Who Can Log In
Grant Administrator Rights
Disable a User
Back Up the Server
Restore the Server
Upgrade the Server
Troubleshooting
```

Avoid requiring administrators to read an architecture manual before operating the system.

A separate developer/architecture manual can explain internals.

---

# 35. Usability Requirements

Treat usability as a functional requirement.

For Version 1:

- Server installation should require no manual configuration file editing.
- Joining a client should require no manual PAM editing.
- Common administration should require no shell access.
- A user should normally be created in under one minute.
- A computer should normally be joined in a few minutes.
- Disabling a user should be one obvious action.
- Every error shown to an administrator should suggest what to do next.
- Backup and restore should each have one primary command.
- Normal upgrades should be automatic or one command.
- Default settings should be safe and useful.

---

# 36. Product Philosophy

The project should continually distinguish between **internal complexity** and **external complexity**.

Complexity that is necessary for security and reliability may exist internally.

Complexity should not be transferred to the administrator.

The administrator should think in terms of:

```text
People
Groups
Computers
Permissions
```

not:

```text
LDAP
Kerberos
PAM
NSS
X.509
DNs
realms
keytabs
schema extensions
replication agreements
```

That distinction should guide every architectural and UI decision.

---

# 37. Primary Success Metric

The best measure of the product is not how many Active Directory features it implements.

The best measure is:

> Can a competent small-business administrator, who is not an identity-management expert, install the system and centrally manage Linux users and computers without outside assistance?

If the answer is yes, the project has achieved something important.

---

# 38. Recommended First Development Target

Do **not** begin by building the full Version 1 feature list.

Begin with the smallest vertical slice:

```text
Central server
      |
      | HTTPS
      |
Linux machine
      |
Linux login
```

Implement exactly this scenario:

1. Start server.
2. Server contains user `mary`.
3. Install client on one Linux machine.
4. Join the machine.
5. Mary logs into that machine using the server-defined credential.
6. Mary's home directory is created.
7. Disable Mary on the server.
8. Mary can no longer start a new login session.

Once that works reliably, the hardest architectural unknowns have been exposed.

Only then add groups, multiple machines, offline login, sudo policy, and a polished UI.

---

# 39. Final Scope Rule

Before adding any feature, ask three questions:

1. Does a typical organization need this to centrally control user or computer access?
2. Can the feature be made simple for the administrator?
3. Does implementing it preserve the project's small, understandable architecture?

If the answer to any of these is no, defer the feature.

The product should win by being **smaller, clearer, and easier to operate**, not by accumulating every capability found in Active Directory.
