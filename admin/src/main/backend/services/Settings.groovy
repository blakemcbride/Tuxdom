package services

import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.restServer.MainServlet
import org.kissweb.restServer.ProcessServlet
import com.tuxdom.Settings as SysSettings
import com.tuxdom.audit.Audit
import com.tuxdom.auth.AdminRoles
import com.tuxdom.auth.PasswordPolicy
import org.apache.logging.log4j.LogManager
import org.apache.logging.log4j.Logger

/**
 * The Settings screen's data.
 *
 * Product plan section 11 lists Settings as one of eight navigation items, and
 * section 35 requires that common administration need no shell access. Before
 * this existed the only way to change a setting was to edit the database by
 * hand, which fails both.
 *
 * <h2>Why only some settings are editable here</h2>
 *
 * The server runs as the unprivileged <b>tuxdom</b> account, and
 * <b>/etc/tuxdom/server.ini</b> is mode 0640 owned by
 * <b>root:tuxdom</b> -- readable, not writable. That is deliberate and
 * should stay: the file holds the database password and the path to the policy
 * signing key, and a web console able to rewrite its own credentials is a much
 * larger attack surface than one that cannot. An administrator who has taken
 * over the console could otherwise repoint the server at a database they
 * control.
 *
 * So settings split in two, and the split is the security boundary rather than
 * an inconvenience:
 *
 * <ul>
 *   <li><b>Database-backed</b> (system_setting, and the organization name) --
 *       editable here.</li>
 *   <li><b>File-backed</b> (server.ini) -- shown read-only, with the file named
 *       and a note that changing them needs a restart. Paths are shown; the
 *       contents of a key or certificate never are.</li>
 * </ul>
 *
 * A third group is database-backed but still read-only: the POSIX id bases.
 * Section 16 makes those immutable once chosen, because changing them would
 * give every existing user a different uid on every managed computer.
 */
class Settings {

    private static final Logger logger = LogManager.getLogger(Settings.class)

    /** Keys this screen may write.  Anything else is refused by name. */
    private static final List<String> EDITABLE = [
        'organizationName',
        SysSettings.OFFLINE_CACHE_DAYS,
        SysSettings.STALE_COMPUTER_DAYS,
        SysSettings.MFA_REQUIREMENT,
        SysSettings.MFA_REQUIRE_SSO,
        SysSettings.PASSWORD_MIN_LENGTH
    ]

    private static final int DEFAULT_STALE_DAYS = 7

    /**
     * Where the running server read its configuration from.  The packaged
     * server is told by its unit; a development tree falls back to the in-tree
     * copy, the same order KissInit uses.
     */
    private static String configFile() {
        String env = System.getenv("TUXDOM_CONFIG")
        if (env != null && !env.isEmpty())
            return env
        if (new File("/etc/tuxdom/server.ini").isFile())
            return "/etc/tuxdom/server.ini"
        return "application.ini (in the backend directory)"
    }

    private static JSONObject row(String key, String label, Object value, boolean editable,
                                  String kind, String note) {
        JSONObject o = new JSONObject()
        o.put("key", key)
        o.put("label", label)
        o.put("value", value == null ? "" : String.valueOf(value))
        o.put("editable", editable)
        o.put("kind", kind)          // database | file | derived
        o.put("note", note == null ? "" : note)
        return o
    }

    /**
     * Everything the Settings screen shows.
     */
    void list(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {

        Record org = db.fetchOne("select organization_id, name from organization order by organization_id")
        String orgName = org == null ? "" : org.getString("name")

        JSONArray editable = new JSONArray()
        editable.put(row('organizationName', 'Organization name', orgName, true, 'database',
                         'Shown in the console and to computers as they join.'))
        editable.put(row(SysSettings.OFFLINE_CACHE_DAYS, 'Offline login window (days)',
                         SysSettings.getLong(db, SysSettings.OFFLINE_CACHE_DAYS, 14), true, 'database',
                         'How long a laptop away from the network may keep letting a ' +
                         'central user in. Shorter is safer and strands travellers sooner; ' +
                         'this is the trade-off, and there is no setting that avoids it.'))
        editable.put(row(SysSettings.STALE_COMPUTER_DAYS, 'Call a computer stale after (days)',
                         SysSettings.getLong(db, SysSettings.STALE_COMPUTER_DAYS, DEFAULT_STALE_DAYS),
                         true, 'database',
                         'Only affects what the dashboard draws attention to.'))

        editable.put(row(SysSettings.PASSWORD_MIN_LENGTH, 'Minimum password length',
                         PasswordPolicy.minimumLength(db), true, 'database',
                         'Length is the rule; there are deliberately no requirements about ' +
                         'uppercase, digits or punctuation. Those push people toward ' +
                         'Password1! and toward writing passwords down, which lowers the ' +
                         'strength of the passwords actually in use.'))

        //  Version 2 plan section 29 wants the organization's authentication
        //  requirement readable in one line, so this is one choice rather than
        //  a row of independent switches.
        editable.put(row(SysSettings.MFA_REQUIREMENT, 'Require a second factor for the console',
                         SysSettings.get(db, SysSettings.MFA_REQUIREMENT) ?: SysSettings.MFA_OPTIONAL,
                         true, 'database',
                         'One of OPTIONAL, ADMINISTRATORS, EVERYONE. Anyone who has enrolled ' +
                         'an authenticator is always asked, whatever this says. This governs ' +
                         'the console only: a computer that cannot reach this server could not ' +
                         'check a code, so requiring one here never stops anyone logging in to ' +
                         'the machine in front of them.'))

        //  Section 4 lists "remote application login" as its own choice, and it
        //  is: the console is reached from the office, while the single sign-on
        //  form is reachable by anyone who knows a client id -- in many
        //  deployments, the open internet.  An organization can reasonably want
        //  a code there and not here.
        editable.put(row(SysSettings.MFA_REQUIRE_SSO,
                         'Require a second factor for application sign-in',
                         String.valueOf(SysSettings.getBoolean(db, SysSettings.MFA_REQUIRE_SSO, false)),
                         true, 'database',
                         'true or false. Applies when somebody signs in to an application ' +
                         'through single sign-on. Somebody who has enrolled an authenticator ' +
                         'is always asked, whatever this says. Turning it on refuses anyone ' +
                         'who has not enrolled, so tell people to set one up first.'))

        JSONArray readOnly = new JSONArray()
        readOnly.put(row('posix_uid_base', 'POSIX uid base',
                         SysSettings.getLong(db, SysSettings.POSIX_UID_BASE, 0), false, 'derived',
                         'Fixed when this server was installed. Changing it would give every ' +
                         'existing person a different uid on every computer, so it cannot be changed.'))
        readOnly.put(row('posix_gid_base', 'POSIX gid base',
                         SysSettings.getLong(db, SysSettings.POSIX_GID_BASE, 0), false, 'derived', ''))
        readOnly.put(row('policy_version', 'Policy version',
                         SysSettings.getLong(db, SysSettings.POLICY_VERSION, 0), false, 'derived',
                         'Increases whenever anything a computer obeys changes.'))
        readOnly.put(row('schema_version', 'Database schema version',
                         SysSettings.getLong(db, SysSettings.SCHEMA_VERSION, 0), false, 'derived', ''))

        //  File-backed.  Named, never editable here, and never showing contents.
        String cfg = configFile()
        JSONArray fileBacked = new JSONArray()
        fileBacked.put(row('AgentClockSkewSeconds', 'Allowed clock skew (seconds)',
                           MainServlet.getEnvironment('AgentClockSkewSeconds') ?: '60', false, 'file', ''))
        fileBacked.put(row('EnrollmentCodeTtlSeconds', 'Enrollment code lifetime (seconds)',
                           MainServlet.getEnvironment('EnrollmentCodeTtlSeconds') ?: '900', false, 'file', ''))
        fileBacked.put(row('TlsCertificateFile', 'TLS certificate',
                           MainServlet.getEnvironment('TlsCertificateFile') ?: '(not set)', false, 'file',
                           'The certificate joining computers bind their enrollment to.'))
        fileBacked.put(row('PolicySigningKeyFile', 'Policy signing key',
                           MainServlet.getEnvironment('PolicySigningKeyFile') ?: '(not set)', false, 'file',
                           'The highest-value secret here. Its path is shown; its contents are not.'))
        String insecure = MainServlet.getEnvironment('AllowInsecureEnrollment')
        if (insecure != null && insecure.equalsIgnoreCase('true')) {
            fileBacked.put(row('AllowInsecureEnrollment', 'Insecure enrollment', 'ENABLED', false, 'file',
                               'Computers may join without proving they reached this server. ' +
                               'Development only -- remove this from the configuration file.'))
        }

        outjson.put('editable', editable)
        outjson.put('readOnly', readOnly)
        outjson.put('fileBacked', fileBacked)
        outjson.put('configFile', cfg)
        outjson.put('backup', backupStatus())
    }

    /**
     * When the last backup ran, from the status file the backup command leaves
     * behind.
     *
     * The console never reads the backups themselves. They live in
     * /var/backups/tuxdom, owned by root, full of private keys and a
     * database password; widening this server's access to that directory so a
     * screen could show a date would be a poor trade. The backup command writes
     * a small status file into the server's own state directory instead, so the
     * console learns that a backup happened without gaining the ability to read
     * one.
     */
    private static JSONObject backupStatus() {
        JSONObject b = new JSONObject()
        File f = new File('/var/lib/tuxdom-server/last-backup.json')
        if (!f.isFile()) {
            b.put('known', false)
            return b
        }
        try {
            JSONObject saved = new JSONObject(f.getText('UTF-8'))
            b.put('known', true)
            b.put('when', saved.getString('when', ''))
            b.put('path', saved.getString('path', ''))
            b.put('sizeBytes', saved.getLong('sizeBytes', 0L))
            b.put('signingKeyIncluded', saved.getBoolean('signingKeyIncluded', false))
            long epoch = saved.getLong('epoch', 0L)
            if (epoch > 0)
                b.put('ageHours', (long) ((System.currentTimeMillis() / 1000L - epoch) / 3600L))
        } catch (Exception e) {
            //  Log it.  This catch previously swallowed the reason, and the
            //  screen simply said "never backed up" for a server that had been
            //  backed up minutes earlier -- a wrong answer that looks like a
            //  correct one is the worst thing a status panel can do.
            logger.error("could not read " + f + ": " + e.getMessage(), e)
            b.put('known', false)
        }
        return b
    }

    /**
     * Change one setting.
     *
     * Refuses anything not in EDITABLE, and says where that setting actually
     * lives rather than failing blankly -- an administrator who cannot change a
     * value needs to know whether they are looking at a bug, a permission
     * problem, or a deliberate boundary.
     */
    void update(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        String actor = servlet.getUserData().getUsername()

        //  Section 30: a User Administrator "cannot modify server settings".
        //  Checked here rather than in the screen, because a screen that hides
        //  a button is a courtesy and this is the control.
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_SETTINGS)

        String key   = injson.getString('key')
        String value = injson.getString('value')

        if (key == null || key.isEmpty())
            throw new Exception('No setting was named.')
        if (value == null)
            value = ''
        value = value.trim()

        if (!EDITABLE.contains(key)) {
            throw new Exception('"' + key + '" cannot be changed from the console. ' +
                                'Settings that live in ' + configFile() + ' are edited there and ' +
                                'take effect on restart; the POSIX id bases are fixed for the life ' +
                                'of this installation.')
        }

        String before
        if (key == 'organizationName') {
            if (value.isEmpty())
                throw new Exception('The organization name cannot be empty.')
            if (value.length() > 200)
                throw new Exception('The organization name is limited to 200 characters.')
            Record org = db.fetchOne('select * from organization order by organization_id')
            if (org == null)
                throw new Exception('This server has no organization yet.')
            before = org.getString('name')
            org.set('name', value)
            org.update()
        } else if (key == SysSettings.PASSWORD_MIN_LENGTH) {
            long n
            try {
                n = Long.parseLong(value)
            } catch (NumberFormatException e) {
                throw new Exception('"' + value + '" is not a number.')
            }
            if (n < PasswordPolicy.FLOOR)
                throw new Exception('Below ' + PasswordPolicy.FLOOR + ' characters, length stops ' +
                                    'being the protection it is being relied on to be.')
            if (n > 128)
                throw new Exception('That is longer than anyone will type; pick something smaller.')
            before = String.valueOf(PasswordPolicy.minimumLength(db))
            SysSettings.put(db, key, String.valueOf(n))
            value = String.valueOf(n)
        } else if (key == SysSettings.MFA_REQUIREMENT) {
            String v = value.toUpperCase()
            if (![SysSettings.MFA_OPTIONAL, SysSettings.MFA_ADMINISTRATORS, SysSettings.MFA_EVERYONE].contains(v)) {
                throw new Exception('Choose one of OPTIONAL, ADMINISTRATORS or EVERYONE.')
            }
            //  Turning this up while no administrator has enrolled would be a
            //  way to lock the organization out of its own console, so the
            //  sign-in path treats "required but not enrolled" as a prompt to
            //  enrol rather than a refusal.  Saying so here means nobody has to
            //  discover it.
            before = SysSettings.get(db, SysSettings.MFA_REQUIREMENT) ?: SysSettings.MFA_OPTIONAL
            SysSettings.put(db, SysSettings.MFA_REQUIREMENT, v)
            value = v
        } else if (key == SysSettings.MFA_REQUIRE_SSO) {
            String v = value.trim().toLowerCase()
            if (!['true', 'false'].contains(v)) {
                throw new Exception('Choose true or false.')
            }
            before = String.valueOf(SysSettings.getBoolean(db, SysSettings.MFA_REQUIRE_SSO, false))
            SysSettings.put(db, SysSettings.MFA_REQUIRE_SSO, v)
            value = v
        } else {
            long n
            try {
                n = Long.parseLong(value)
            } catch (NumberFormatException e) {
                throw new Exception('"' + value + '" is not a number.')
            }
            if (n < 1)
                throw new Exception('That must be at least 1 day.')
            if (n > 3650)
                throw new Exception('That is more than ten years; pick something smaller.')
            before = String.valueOf(SysSettings.getLong(db, key, 0))
            SysSettings.put(db, key, String.valueOf(n))

            //  The offline window travels in the policy snapshot, so a change
            //  that did not bump the version would apply to computers that join
            //  later and not to the ones already out there -- the worst kind of
            //  half-applied setting, because nothing looks wrong.
            if (key == SysSettings.OFFLINE_CACHE_DAYS)
                SysSettings.bumpPolicyVersion(db)
        }

        Audit.admin(db, Audit.SETTING_CHANGED, actor, 'SETTING', key,
                    'Changed from "' + before + '" to "' + value + '"')

        outjson.put('key', key)
        outjson.put('value', value)
    }
}
