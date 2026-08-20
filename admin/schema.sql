--
--  tuxdom -- central identity and access database
--
--  This file creates a FRESH installation.  Upgrades to an existing
--  installation are performed by com.tuxdom.migrate.MigrationNNN classes,
--  never by editing this file.  When you change the schema here you must also
--  add the corresponding migration.
--
--  See IMPLEMENTATION-PLAN.md section 11.2.
--

-- ---------------------------------------------------------------------------
--  Organization and settings
-- ---------------------------------------------------------------------------

CREATE TABLE organization (
    organization_id  serial       NOT NULL PRIMARY KEY,
    name             varchar(200) NOT NULL,
    created          timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

--  Internal configuration decided at "tuxdom init" and never edited
--  through the UI.  The POSIX id base in particular is immutable once users
--  exist -- see IMPLEMENTATION-PLAN.md section 3.1.
CREATE TABLE system_setting (
    setting_key    varchar(64)  NOT NULL PRIMARY KEY,
    setting_value  varchar(500) NOT NULL,
    modified       timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- ---------------------------------------------------------------------------
--  Users, credentials, groups
-- ---------------------------------------------------------------------------

CREATE TABLE sd_user (
    user_id       serial       NOT NULL PRIMARY KEY,
    username      varchar(32)  NOT NULL UNIQUE,
    display_name  varchar(200) NOT NULL,
    email         varchar(200),
    enabled       boolean      NOT NULL DEFAULT true,
    is_admin      boolean      NOT NULL DEFAULT false,
    posix_uid     bigint       NOT NULL UNIQUE,
    posix_gid     bigint       NOT NULL,          -- user private group
    login_shell   varchar(100) NOT NULL DEFAULT '/bin/bash',
    home_dir      varchar(200),                   -- null => /home/<username>
    created       timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    modified      timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_auth     timestamp,
    expires       timestamp,
    notes         varchar(500),
    --  Section 9.2: switch off all of a person's SSH access without touching
    --  their ordinary desktop login.  A switch rather than deleting their keys,
    --  because deleted keys have to be re-registered and nobody remembers which
    --  ones there were.
    ssh_enabled   boolean      NOT NULL DEFAULT true,
    CONSTRAINT sd_user_name_chk CHECK (username ~ '^[a-z_][a-z0-9_-]*$')
);

CREATE INDEX sd_user_enabled_idx ON sd_user (enabled);

--  One credential row per user.  Argon2id only; the algorithm column exists so
--  a future parameter change can be rolled forward per-user on next login
--  rather than requiring a flag day.
CREATE TABLE credential (
    user_id    integer      NOT NULL PRIMARY KEY REFERENCES sd_user (user_id) ON DELETE CASCADE,
    algorithm  varchar(32)  NOT NULL,
    hash       varchar(255) NOT NULL,
    updated    timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE sd_group (
    group_id     serial       NOT NULL PRIMARY KEY,
    name         varchar(32)  NOT NULL UNIQUE,
    description  varchar(200),
    posix_gid    bigint       NOT NULL UNIQUE,
    enabled      boolean      NOT NULL DEFAULT true,
    is_private   boolean      NOT NULL DEFAULT false,   -- user private group
    created      timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    modified     timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT sd_group_name_chk CHECK (name ~ '^[a-z_][a-z0-9_-]*$')
);

CREATE TABLE user_group (
    user_id   integer NOT NULL REFERENCES sd_user (user_id)  ON DELETE CASCADE,
    group_id  integer NOT NULL REFERENCES sd_group (group_id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, group_id)
);

CREATE INDEX user_group_group_idx ON user_group (group_id);

-- ---------------------------------------------------------------------------
--  Computers
-- ---------------------------------------------------------------------------

CREATE TABLE computer (
    computer_id             serial       NOT NULL PRIMARY KEY,
    machine_id              varchar(64)  NOT NULL UNIQUE,   -- server-issued opaque id
    hostname                varchar(255) NOT NULL,
    display_name            varchar(200),
    os_name                 varchar(100),
    os_version              varchar(100),
    kernel_version          varchar(100),
    agent_version           varchar(32),
    enrolled                timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_checkin            timestamp,
    last_ip                 varchar(64),
    enabled                 boolean      NOT NULL DEFAULT true,
    policy_version_applied  bigint,
    has_cached_credentials  boolean      NOT NULL DEFAULT false
);

CREATE INDEX computer_enabled_idx ON computer (enabled);

--  Ed25519 public key proving machine identity.  One active row per computer;
--  superseded keys are retained with revoked set so audit history stays intact.
CREATE TABLE machine_credential (
    machine_credential_id  serial       NOT NULL PRIMARY KEY,
    computer_id            integer      NOT NULL REFERENCES computer (computer_id) ON DELETE CASCADE,
    algorithm              varchar(32)  NOT NULL DEFAULT 'Ed25519',
    public_key             varchar(255) NOT NULL,           -- base64 raw 32 bytes
    created                timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked                timestamp
);

CREATE INDEX machine_credential_computer_idx ON machine_credential (computer_id);

--  Enrollment codes are stored hashed.  A stolen database therefore does not
--  yield usable codes.  See IMPLEMENTATION-PLAN.md section 6.
CREATE TABLE enrollment_code (
    enrollment_code_id  serial       NOT NULL PRIMARY KEY,
    code_hash           varchar(128) NOT NULL UNIQUE,
    created_by          integer      REFERENCES sd_user (user_id),
    created             timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires             timestamp    NOT NULL,
    used_at             timestamp,
    used_by_computer    integer      REFERENCES computer (computer_id) ON DELETE SET NULL,
    note                varchar(200)
);

CREATE INDEX enrollment_code_expires_idx ON enrollment_code (expires);


-- ---------------------------------------------------------------------------
--  Computer groups
-- ---------------------------------------------------------------------------

CREATE TABLE computer_group (
    computer_group_id serial       NOT NULL PRIMARY KEY,
    name              varchar(64)  NOT NULL UNIQUE,
    description       varchar(200),
    created           timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    modified          timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE computer_group_member (
    computer_group_id integer NOT NULL REFERENCES computer_group (computer_group_id) ON DELETE CASCADE,
    computer_id       integer NOT NULL REFERENCES computer (computer_id) ON DELETE CASCADE,
    PRIMARY KEY (computer_group_id, computer_id)
);

CREATE INDEX computer_group_member_computer_idx ON computer_group_member (computer_id);

-- ---------------------------------------------------------------------------
--  Access rules
--
--  permission is a closed vocabulary.  The product plan warns specifically
--  against generalizing this into a framework able to describe every possible
--  permission, so adding a verb here should be a deliberate decision.
--
--  Subjects and targets use two junction tables with a discriminator rather
--  than four separate tables: same expressiveness, and the evaluator reads as
--  one query instead of a union of four.
-- ---------------------------------------------------------------------------

CREATE TABLE access_rule (
    access_rule_id serial      NOT NULL PRIMARY KEY,
    permission     varchar(16) NOT NULL,
    enabled        boolean     NOT NULL DEFAULT true,
    description    varchar(200),
    created        timestamp   NOT NULL DEFAULT CURRENT_TIMESTAMP,
    modified       timestamp   NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT access_rule_permission_chk CHECK (permission IN ('LOGIN','DENY','SUDO','SSH'))
);

CREATE TABLE access_rule_subject (
    access_rule_id integer     NOT NULL REFERENCES access_rule (access_rule_id) ON DELETE CASCADE,
    subject_type   varchar(16) NOT NULL,
    subject_id     integer,
    CONSTRAINT access_rule_subject_type_chk CHECK (subject_type IN ('USER','GROUP','ALL_USERS'))
);

CREATE TABLE access_rule_target (
    access_rule_id integer     NOT NULL REFERENCES access_rule (access_rule_id) ON DELETE CASCADE,
    target_type    varchar(16) NOT NULL,
    target_id      integer,
    CONSTRAINT access_rule_target_type_chk CHECK (target_type IN ('COMPUTER','COMPUTER_GROUP','ALL_COMPUTERS'))
);

CREATE INDEX access_rule_subject_rule_idx ON access_rule_subject (access_rule_id);
CREATE INDEX access_rule_target_rule_idx  ON access_rule_target (access_rule_id);

-- ---------------------------------------------------------------------------
--  Audit
-- ---------------------------------------------------------------------------

CREATE TABLE audit_event (
    audit_event_id  serial       NOT NULL PRIMARY KEY,
    ts              timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    event_type      varchar(64)  NOT NULL,
    actor_type      varchar(16),          -- ADMIN | USER | MACHINE | SYSTEM
    actor_id        varchar(64),
    target_type     varchar(16),          -- USER | GROUP | COMPUTER | RULE
    target_id       varchar(64),
    computer_id     integer      REFERENCES computer (computer_id) ON DELETE SET NULL,
    source_ip       varchar(64),
    result          varchar(16)  NOT NULL,  -- SUCCESS | FAILURE | DENIED
    detail          text
);

CREATE INDEX audit_event_ts_idx     ON audit_event (ts);
CREATE INDEX audit_event_type_idx   ON audit_event (event_type);
CREATE INDEX audit_event_target_idx ON audit_event (target_type, target_id);
CREATE INDEX audit_event_actor_idx  ON audit_event (actor_type, actor_id);

-- ---------------------------------------------------------------------------
--  Seed data
--
--  posix id base 1879048192 comes from systemd's documented "unused" range
--  above the container block (see IMPLEMENTATION-PLAN.md section 3.1).
--  schema_version is owned by com.tuxdom.migrate.SchemaMigrator.
-- ---------------------------------------------------------------------------

INSERT INTO system_setting (setting_key, setting_value) VALUES
    ('schema_version',    '9'),
    ('posix_uid_base',    '1879048192'),
    ('posix_uid_range',   '10000000'),
    ('posix_uid_next',    '1879048192'),
    ('posix_gid_base',    '1889048192'),
    ('posix_gid_range',   '10000000'),
    ('posix_gid_next',    '1889048192'),
    ('policy_version',    '1'),
    ('offline_cache_days','14');

-- ---------------------------------------------------------------------------
--  Starting access
--
--  Access is default-deny: a user with no rule granting login gets none.  A
--  brand-new installation therefore starts with one explicit rule so that the
--  first computer to join is usable, and so an administrator can SEE what is
--  granting access rather than inferring it.  Delete it once real rules exist.
--  Migration004AccessRules seeds the identical rule on an upgraded database.
-- ---------------------------------------------------------------------------

INSERT INTO access_rule (permission, description) VALUES
    ('LOGIN', 'Everyone may sign in to every computer.  This is the starting rule; delete it once you have added the rules you want.');

INSERT INTO access_rule_subject (access_rule_id, subject_type)
    SELECT access_rule_id, 'ALL_USERS' FROM access_rule;

INSERT INTO access_rule_target (access_rule_id, target_type)
    SELECT access_rule_id, 'ALL_COMPUTERS' FROM access_rule;


-- ---------------------------------------------------------------------------
--  Multi-factor authentication.  Version 2 plan section 4.
--
--  Migration005Mfa creates exactly these on an upgraded database; the two must
--  stay identical, or a fresh installation and an upgraded one diverge in a way
--  nothing notices until something fails on one of them.
--
--  confirmed is the lockout guard: a credential exists from the moment
--  enrollment starts, so the secret is stable while the user photographs a QR
--  code, but it is not a second factor until a code from it has been proved to
--  work.  Without that, an abandoned enrollment silently locks the account at
--  the next sign-in.
--
--  secret is stored reversibly because TOTP requires the server to compute the
--  same code the authenticator does.  That is why section 4.1 says an
--  administrator may reset a credential and never read one back: nothing
--  returns this column once enrollment is complete.
-- ---------------------------------------------------------------------------

CREATE TABLE mfa_credential (
    mfa_credential_id serial      NOT NULL PRIMARY KEY,
    user_id           integer     NOT NULL UNIQUE REFERENCES sd_user (user_id) ON DELETE CASCADE,
    kind              varchar(16) NOT NULL DEFAULT 'TOTP',
    secret            varchar(64) NOT NULL,
    confirmed         boolean     NOT NULL DEFAULT false,
    last_step         bigint,
    created           timestamp   NOT NULL DEFAULT CURRENT_TIMESTAMP,
    confirmed_at      timestamp,
    last_used         timestamp,
    CONSTRAINT mfa_credential_kind_chk CHECK (kind IN ('TOTP'))
);

CREATE TABLE recovery_code (
    recovery_code_id serial       NOT NULL PRIMARY KEY,
    user_id          integer      NOT NULL REFERENCES sd_user (user_id) ON DELETE CASCADE,
    code_hash        varchar(255) NOT NULL,
    created          timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    used_at          timestamp
);

CREATE INDEX recovery_code_user_idx ON recovery_code (user_id);


-- ---------------------------------------------------------------------------
--  Predefined administrator roles.  Version 2 plan section 30.
--
--  Four roles, fixed.  The section ends "do not create a general permission
--  editor in Version 2", so what each role may do lives in
--  com.tuxdom.auth.AdminRoles rather than in data -- nobody can compose a
--  role nobody understands, and "who can do what" is answered by reading one
--  file rather than by running a query.
--
--  is_admin stays and stays meaningful: it is "may reach the console at all".
--  The role says what they may do once inside.
--
--  Migration006AdminRoles creates the same tables and seeds the same four rows
--  on an upgraded database, and additionally makes every existing administrator
--  a System Administrator -- without which an upgrade would strip everyone's
--  rights and leave nobody able to put them back.
-- ---------------------------------------------------------------------------

CREATE TABLE admin_role (
    admin_role_id serial      NOT NULL PRIMARY KEY,
    code          varchar(32) NOT NULL UNIQUE,
    name          varchar(64) NOT NULL,
    description   varchar(300),
    CONSTRAINT admin_role_code_chk CHECK (code IN
        ('SYSTEM_ADMINISTRATOR','USER_ADMINISTRATOR','COMPUTER_ADMINISTRATOR','AUDITOR'))
);

CREATE TABLE admin_role_assignment (
    user_id       integer NOT NULL REFERENCES sd_user (user_id) ON DELETE CASCADE,
    admin_role_id integer NOT NULL REFERENCES admin_role (admin_role_id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, admin_role_id)
);

INSERT INTO admin_role (code, name, description) VALUES
    ('SYSTEM_ADMINISTRATOR',   'System Administrator',   'Full control, including server settings and other administrators.'),
    ('USER_ADMINISTRATOR',     'User Administrator',     'Create and disable people, manage groups, reset authentication.  Cannot change server settings or other administrators.'),
    ('COMPUTER_ADMINISTRATOR', 'Computer Administrator', 'Enroll computers, manage computer groups and access rules, see machine status.'),
    ('AUDITOR',                'Auditor',                'Read-only: people, computers, access rules and the audit log.');

--  The first administrator is a System Administrator.  Bootstrap creates that
--  account; this gives it the role, so a fresh installation and an upgraded one
--  start in the same place.
INSERT INTO admin_role_assignment (user_id, admin_role_id)
    SELECT u.user_id, r.admin_role_id
      FROM sd_user u, admin_role r
     WHERE u.is_admin = true AND r.code = 'SYSTEM_ADMINISTRATOR';


-- ---------------------------------------------------------------------------
--  A register of web sessions.  Version 2 plan section 37.
--
--  Kiss keeps sessions in memory and cannot enumerate the ones belonging to a
--  given person, which is exactly what the "your sessions" screen is.  The row
--  is not the session -- the framework's cache still authenticates -- this is a
--  register of them and a revocation list, and a session whose row says revoked
--  is refused on its next request whatever the cache thinks.
--
--  session_uuid is the identifier the browser already holds, so storing it
--  creates no new secret: a stolen row lets somebody revoke a session, not use
--  one.  Migration007Sessions creates the same table on an upgraded database.
-- ---------------------------------------------------------------------------

CREATE TABLE user_session (
    user_session_id serial       NOT NULL PRIMARY KEY,
    session_uuid    varchar(64)  NOT NULL UNIQUE,
    user_id         integer      NOT NULL REFERENCES sd_user (user_id) ON DELETE CASCADE,
    started         timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen       timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    source_ip       varchar(64),
    user_agent      varchar(300),
    revoked_at      timestamp,
    revoked_by      varchar(64)
);

CREATE INDEX user_session_user_idx ON user_session (user_id);


-- ---------------------------------------------------------------------------
--  Central SSH public keys.  Version 2 plan section 9.
--
--  The server stores public keys only.  SSH is its own permission rather than a
--  consequence of LOGIN, which is what lets section 9.2 work: an administrator
--  can switch off all of a person's SSH access without touching their ordinary
--  desktop login.  Folding the two together would make them one decision with
--  no way back.
--
--  Migration008SshKeys makes the same changes to an upgraded database, and
--  grants nothing: no SSH rule exists until somebody creates one, which is the
--  right default for a permission that opens a network path to a server.
-- ---------------------------------------------------------------------------

CREATE TABLE ssh_public_key (
    ssh_public_key_id serial       NOT NULL PRIMARY KEY,
    user_id           integer      NOT NULL REFERENCES sd_user (user_id) ON DELETE CASCADE,
    label             varchar(64)  NOT NULL,
    key_type          varchar(32)  NOT NULL,
    public_key        text         NOT NULL,
    fingerprint       varchar(80)  NOT NULL,
    created           timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used         timestamp,
    UNIQUE (user_id, fingerprint)
);

CREATE INDEX ssh_public_key_user_idx ON ssh_public_key (user_id);


-- ---------------------------------------------------------------------------
--  Computer policies.  Version 2 plan sections 11 to 15.
--
--  There is deliberately no table of setting definitions.  Section 11 says
--  policies "must not become a general-purpose configuration language", so what
--  a setting IS lives in com.tuxdom.policy.SettingCatalog, in code, and
--  this schema records only which of them a policy sets and to what.
--
--  policy_assignment mirrors access_rule_target on purpose -- the same three
--  shapes and the same discriminator -- because an administrator who has
--  learned how access rules reach machines already knows how policies do.
-- ---------------------------------------------------------------------------

CREATE TABLE policy (
    policy_id   serial       NOT NULL PRIMARY KEY,
    name        varchar(64)  NOT NULL UNIQUE,
    description varchar(300),
    enabled     boolean      NOT NULL DEFAULT true,
    created     timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    modified    timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

--  A policy that does not mention a setting says nothing about it, rather than
--  saying "the default" -- which is what makes precedence resolvable.
CREATE TABLE policy_setting (
    policy_id     integer      NOT NULL REFERENCES policy (policy_id) ON DELETE CASCADE,
    setting_key   varchar(64)  NOT NULL,
    setting_value varchar(200) NOT NULL,
    PRIMARY KEY (policy_id, setting_key)
);

CREATE TABLE policy_assignment (
    policy_assignment_id serial      NOT NULL PRIMARY KEY,
    policy_id            integer     NOT NULL REFERENCES policy (policy_id) ON DELETE CASCADE,
    target_type          varchar(16) NOT NULL,
    target_id            integer,
    CONSTRAINT policy_assignment_target_chk
        CHECK (target_type IN ('ALL_COMPUTERS','COMPUTER_GROUP','COMPUTER'))
);

CREATE INDEX policy_assignment_policy_idx ON policy_assignment (policy_id);
