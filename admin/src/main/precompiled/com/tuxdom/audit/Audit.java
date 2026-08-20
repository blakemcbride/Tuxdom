package com.tuxdom.audit;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.kissweb.database.Connection;
import org.kissweb.database.Record;

/**
 * Records security-relevant activity.
 * <br><br>
 * Audit writing must never be able to fail a legitimate operation.  If the
 * audit insert throws, the exception is swallowed and reported to the log
 * rather than propagated -- an administrator who cannot disable a compromised
 * account because the audit table is full is worse off than one whose audit
 * trail has a gap.  The gap is visible; a failed disable might not be.
 */
public class Audit {

    private static final Logger logger = LogManager.getLogger(Audit.class);

    //  Event types.  Kept as constants so a typo becomes a compile error rather
    //  than an event that silently never matches an audit-log filter.
    public static final String USER_CREATED        = "USER_CREATED";
    public static final String USER_MODIFIED       = "USER_MODIFIED";
    public static final String USER_ENABLED        = "USER_ENABLED";
    public static final String USER_DISABLED       = "USER_DISABLED";
    public static final String USER_DELETED        = "USER_DELETED";
    public static final String CREDENTIAL_RESET    = "CREDENTIAL_RESET";
    public static final String GROUP_CREATED       = "GROUP_CREATED";
    public static final String GROUP_MODIFIED      = "GROUP_MODIFIED";
    public static final String GROUP_DELETED       = "GROUP_DELETED";
    public static final String MEMBERSHIP_CHANGED  = "MEMBERSHIP_CHANGED";
    public static final String COMPUTER_ENROLLED   = "COMPUTER_ENROLLED";
    public static final String COMPUTER_DISABLED   = "COMPUTER_DISABLED";
    public static final String COMPUTER_ENABLED    = "COMPUTER_ENABLED";
    public static final String COMPUTER_LEFT       = "COMPUTER_LEFT";
    public static final String COMPUTER_MODIFIED   = "COMPUTER_MODIFIED";
    public static final String COMPUTER_REMOVED    = "COMPUTER_REMOVED";
    public static final String ENROLL_CODE_REVOKED = "ENROLL_CODE_REVOKED";
    /** An agent upgraded itself and proved it still serves lookups. */
    public static final String AGENT_UPGRADED         = "AGENT_UPGRADED";
    /** An agent upgrade failed or had to be rolled back. */
    public static final String AGENT_UPGRADE_FAILED   = "AGENT_UPGRADE_FAILED";
    public static final String COMPUTER_GROUP_CREATED    = "COMPUTER_GROUP_CREATED";
    public static final String COMPUTER_GROUP_MODIFIED   = "COMPUTER_GROUP_MODIFIED";
    public static final String COMPUTER_GROUP_DELETED    = "COMPUTER_GROUP_DELETED";
    public static final String COMPUTER_GROUP_MEMBERSHIP = "COMPUTER_GROUP_MEMBERSHIP";
    public static final String ACCESS_RULE_CREATED  = "ACCESS_RULE_CREATED";
    public static final String ACCESS_RULE_DELETED  = "ACCESS_RULE_DELETED";
    public static final String ACCESS_RULE_ENABLED  = "ACCESS_RULE_ENABLED";
    public static final String ACCESS_RULE_DISABLED = "ACCESS_RULE_DISABLED";
    //  Granting root on a managed computer is materially different from granting
    //  login, so it gets its own event type.  Filtering by event type is the main
    //  way the audit log is read, and "who changed sudo rights" is exactly the
    //  question that must not require reading every rule change to answer.
    public static final String SUDO_GRANTED  = "SUDO_GRANTED";
    public static final String SUDO_REVOKED  = "SUDO_REVOKED";
    public static final String ENROLL_CODE_CREATED = "ENROLL_CODE_CREATED";
    public static final String ENROLL_CODE_USED    = "ENROLL_CODE_USED";
    public static final String ENROLL_FAILED       = "ENROLL_FAILED";
    public static final String LOGIN_SUCCESS       = "LOGIN_SUCCESS";
    public static final String LOGIN_FAILED        = "LOGIN_FAILED";
    public static final String LOGIN_DENIED        = "LOGIN_DENIED";
    public static final String LOGIN_THROTTLED     = "LOGIN_THROTTLED";
    public static final String CONSOLE_LOGIN       = "CONSOLE_LOGIN";
    public static final String CONSOLE_LOGIN_FAIL  = "CONSOLE_LOGIN_FAIL";
    public static final String POLICY_FETCHED      = "POLICY_FETCHED";
    public static final String AGENT_ERROR         = "AGENT_ERROR";
    public static final String SETTING_CHANGED     = "SETTING_CHANGED";

    //  Multi-factor authentication.  Section 4.2 requires every recovery action
    //  to be audited; these cover enrollment and every way a factor can be
    //  bypassed, removed, or spent.
    public static final String MFA_ENROLLED        = "MFA_ENROLLED";
    public static final String MFA_VERIFY_FAILED   = "MFA_VERIFY_FAILED";
    public static final String MFA_RESET           = "MFA_RESET";
    public static final String MFA_DISABLED        = "MFA_DISABLED";
    public static final String RECOVERY_CODE_USED  = "RECOVERY_CODE_USED";
    public static final String RECOVERY_CODES_ISSUED = "RECOVERY_CODES_ISSUED";
    public static final String RECOVERY_CODES_EXHAUSTED = "RECOVERY_CODES_EXHAUSTED";

    //  Central SSH keys.  Section 9.2 makes revocation a first-class action, so
    //  it gets a first-class event -- "when did that key stop working" is the
    //  question asked after an incident.
    public static final String SSH_KEY_ADDED   = "SSH_KEY_ADDED";
    public static final String SSH_KEY_REMOVED = "SSH_KEY_REMOVED";

    /** A passkey was registered by its owner. */
    public static final String PASSKEY_REGISTERED = "PASSKEY_REGISTERED";

    /** A passkey was removed, by its owner or by an administrator. */
    public static final String PASSKEY_REMOVED = "PASSKEY_REMOVED";
    public static final String SSH_ENABLED     = "SSH_ENABLED";
    public static final String SSH_DISABLED    = "SSH_DISABLED";

    //  Computer policies.  Sections 11-15.
    public static final String POLICY_CREATED  = "POLICY_CREATED";
    public static final String POLICY_MODIFIED = "POLICY_MODIFIED";
    public static final String POLICY_ASSIGNED = "POLICY_ASSIGNED";

    public static final String RESULT_SUCCESS = "SUCCESS";
    public static final String RESULT_FAILURE = "FAILURE";
    public static final String RESULT_DENIED  = "DENIED";

    public static final String ACTOR_ADMIN   = "ADMIN";
    public static final String ACTOR_USER    = "USER";
    public static final String ACTOR_MACHINE = "MACHINE";
    public static final String ACTOR_SYSTEM  = "SYSTEM";

    private Audit() {
    }

    /**
     * Record an event.
     *
     * @param db         the database connection
     * @param eventType  one of the constants on this class
     * @param actorType  who caused it
     * @param actorId    identifier of the actor, or null
     * @param targetType what it happened to, or null
     * @param targetId   identifier of the target, or null
     * @param computerId the computer involved, or null
     * @param sourceIp   the originating address, or null
     * @param result     SUCCESS, FAILURE, or DENIED
     * @param detail     free text shown to the administrator, or null
     */
    public static void log(Connection db, String eventType, String actorType, String actorId,
                           String targetType, String targetId, Integer computerId,
                           String sourceIp, String result, String detail) {
        try {
            Record rec = db.newRecord("audit_event");
            rec.set("event_type",  fit("event_type",  eventType,  64));
            rec.set("actor_type",  fit("actor_type",  actorType,  16));
            rec.set("actor_id",    fit("actor_id",    actorId,    64));
            rec.set("target_type", fit("target_type", targetType, 16));
            rec.set("target_id",   fit("target_id",   targetId,   64));
            rec.set("computer_id", computerId);
            rec.set("source_ip",   fit("source_ip",   sourceIp,   45));
            rec.set("result",      fit("result",      result,     16));
            rec.set("detail",      fit("detail",      detail,     1000));
            rec.addRecord();
        } catch (Exception e) {
            logger.error("could not write audit event " + eventType + ": " + e.getMessage(), e);
        }
    }

    /**
     * Trim a value to what its column can hold.
     * <br><br>
     * <b>This is not tidiness; it is the difference between an operation
     * happening and silently not happening.</b> PostgreSQL aborts the whole
     * transaction when a value overflows its column, and the {@code catch}
     * below then swallows the exception so that a failed audit write does not
     * break the operation being audited. The combination is worse than either
     * alone: the caller's own inserts and updates are discarded at commit, and
     * the caller is told it all succeeded.
     * <br><br>
     * Found exactly that way. A target type of "AGENT_UPDATE_MODE" is
     * seventeen characters and the column holds sixteen, so setting the agent
     * update mode returned success and changed nothing -- no error, no log
     * line, and a setting that read back correctly inside the transaction that
     * was about to be thrown away. One character.
     * <br><br>
     * A truncated audit record is a small loss. An operation that reports
     * success and did not happen is the kind of thing that destroys trust in
     * every other record in the system, so the truncation is logged rather than
     * done quietly.
     *
     * @param column the column name, for the warning
     * @param value  the value, possibly null
     * @param max    the column's width
     * @return the value, trimmed to fit
     */
    private static String fit(String column, String value, int max) {
        if (value == null || value.length() <= max)
            return value;
        logger.warn("audit " + column + " was " + value.length() + " characters and the column "
                  + "holds " + max + "; it has been shortened.  The value was: " + value);
        return value.substring(0, max);
    }

    /**
     * Record an administrative action.
     *
     * @param db         the database connection
     * @param eventType  one of the constants on this class
     * @param adminName  the administrator's username
     * @param targetType what it happened to
     * @param targetId   identifier of the target
     * @param detail     free text, or null
     */
    public static void admin(Connection db, String eventType, String adminName,
                             String targetType, String targetId, String detail) {
        log(db, eventType, ACTOR_ADMIN, adminName, targetType, targetId, null, null, RESULT_SUCCESS, detail);
    }

    /**
     * Record an action taken by an enrolled machine.
     *
     * @param db         the database connection
     * @param eventType  one of the constants on this class
     * @param machineId  the machine identifier
     * @param computerId the computer row id
     * @param sourceIp   the originating address, or null
     * @param result     SUCCESS, FAILURE, or DENIED
     * @param detail     free text, or null
     */
    public static void machine(Connection db, String eventType, String machineId, Integer computerId,
                               String sourceIp, String result, String detail) {
        log(db, eventType, ACTOR_MACHINE, machineId, null, null, computerId, sourceIp, result, detail);
    }
}
