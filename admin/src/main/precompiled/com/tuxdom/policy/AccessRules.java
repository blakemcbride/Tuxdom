package com.tuxdom.policy;

import org.kissweb.database.Connection;
import org.kissweb.database.Record;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Decides who may do what on which computer.
 * <br><br>
 * This is the only place in the product that answers that question. The agent
 * never evaluates rules; it receives the finished answer in a signed policy
 * snapshot. Keeping the decision in one server-side place is what makes every
 * authorization auditable and what keeps the client small enough to review.
 *
 * <h2>The rules of the rules</h2>
 *
 * <b>Default deny.</b> A user with no rule granting them login on a computer
 * does not get login there. An administrator who writes one rule expects it to
 * be a grant, not an addition to an implicit "everyone, everywhere".
 * <br><br>
 * <b>Explicit DENY beats any LOGIN.</b> A DENY rule is how an administrator
 * carves an exception out of a broad grant -- "Developers may log in to all
 * workstations, except Bob, except the payroll machine". If a grant could
 * override a denial, that sentence would have no way to be expressed, and the
 * order rules happened to be created in would start to matter.
 * <br><br>
 * <b>SUDO is independent of LOGIN.</b> Being allowed to use sudo somewhere says
 * nothing about being allowed to log in there, and vice versa. They are
 * evaluated separately so that granting one can never quietly grant the other.
 * SUDO grants are consumed in Phase 5; the vocabulary exists here so the two
 * were never modelled as one flag.
 * <br><br>
 * <b>Disabled rules are ignored entirely</b> -- including disabled DENY rules.
 * Disabling a rule means "as if it were not written".
 */
public class AccessRules {

    public static final String LOGIN = "LOGIN";
    public static final String DENY  = "DENY";
    public static final String SUDO  = "SUDO";

    private AccessRules() {
    }

    /**
     * The user ids permitted to log into a computer.
     *
     * @param db         the database connection
     * @param computerId the computer, or null to evaluate against no specific
     *                   machine (used when previewing a rule)
     * @return the permitted user ids
     * @throws Exception on database error
     */
    public static Set<Integer> usersWhoMayLogIn(Connection db, Integer computerId) throws Exception {
        Set<Integer> allowed = subjectsFor(db, LOGIN, computerId);
        allowed.removeAll(subjectsFor(db, DENY, computerId));
        return allowed;
    }

    /**
     * The user ids permitted to use sudo on a computer.
     * <br><br>
     * A DENY rule removes login, not sudo -- they are separate permissions, and
     * a denial of one must not silently imply the other. Someone denied login
     * simply never gets the chance to use sudo there, so nothing is lost.
     *
     * @param db         the database connection
     * @param computerId the computer
     * @return the permitted user ids
     * @throws Exception on database error
     */
    /** The SSH permission.  See section 10: the vocabulary stays small and explicit. */
    public static final String SSH = "SSH";

    public static Set<Integer> usersWhoMaySudo(Connection db, Integer computerId) throws Exception {
        return subjectsFor(db, SUDO, computerId);
    }

    /**
     * Who may reach this computer over SSH.
     * <br><br>
     * A separate permission from LOGIN, not a consequence of it. Section 9.2
     * requires that all of a person's SSH access can be switched off without
     * touching their ordinary desktop login, and that is only possible while
     * the two are different decisions.
     *
     * @param db         the database connection
     * @param computerId the computer
     * @return the permitted user ids
     * @throws Exception on database error
     */
    public static Set<Integer> usersWhoMaySsh(Connection db, Integer computerId) throws Exception {
        return subjectsFor(db, SSH, computerId);
    }

    /**
     * Resolve every user id named, directly or through a group, by the enabled
     * rules of one permission that apply to one computer.
     */
    private static Set<Integer> subjectsFor(Connection db, String permission, Integer computerId) throws Exception {
        Set<Integer> users = new HashSet<>();

        for (Record rule : db.fetchAll("select access_rule_id from access_rule"
                                       + " where permission = ? and enabled = true", permission)) {
            Integer ruleId = rule.getInt("access_rule_id");
            if (!ruleAppliesTo(db, ruleId, computerId))
                continue;

            for (Record s : db.fetchAll("select subject_type, subject_id from access_rule_subject"
                                        + " where access_rule_id = ?", ruleId)) {
                String type = s.getString("subject_type");
                Integer id  = s.getInt("subject_id");

                if ("ALL_USERS".equals(type)) {
                    for (Record u : db.fetchAll("select user_id from sd_user where enabled = true"))
                        users.add(u.getInt("user_id"));
                } else if ("USER".equals(type)) {
                    if (id != null)
                        users.add(id);
                } else if ("GROUP".equals(type)) {
                    if (id == null)
                        continue;
                    //  A disabled group grants nothing.  Disabling a group is a
                    //  way to suspend the access it confers without unpicking
                    //  every rule that mentions it.
                    for (Record u : db.fetchAll("select ug.user_id from user_group ug"
                                                + " join sd_group g on g.group_id = ug.group_id"
                                                + " where ug.group_id = ? and g.enabled = true", id))
                        users.add(u.getInt("user_id"));
                }
            }
        }
        return users;
    }

    /**
     * Does a rule's target list cover this computer?
     */
    private static boolean ruleAppliesTo(Connection db, Integer ruleId, Integer computerId) throws Exception {
        for (Record t : db.fetchAll("select target_type, target_id from access_rule_target"
                                    + " where access_rule_id = ?", ruleId)) {
            String type = t.getString("target_type");
            Integer id  = t.getInt("target_id");

            if ("ALL_COMPUTERS".equals(type))
                return true;
            if (computerId == null)
                continue;
            if ("COMPUTER".equals(type) && computerId.equals(id))
                return true;
            if ("COMPUTER_GROUP".equals(type) && id != null) {
                if (db.fetchOne("select 1 from computer_group_member"
                                + " where computer_group_id = ? and computer_id = ?", id, computerId) != null)
                    return true;
            }
        }
        return false;
    }

    /**
     * The computers a rule currently covers, for showing an administrator what
     * a rule actually affects rather than what it nominally says.
     *
     * @param db     the database connection
     * @param ruleId the rule
     * @return matching computer ids
     * @throws Exception on database error
     */
    public static Set<Integer> computersCovered(Connection db, Integer ruleId) throws Exception {
        Set<Integer> ids = new HashSet<>();
        for (Record c : db.fetchAll("select computer_id from computer")) {
            if (ruleAppliesTo(db, ruleId, c.getInt("computer_id")))
                ids.add(c.getInt("computer_id"));
        }
        return ids;
    }

    // -----------------------------------------------------------------------
    //  Human-readable rendering
    //
    //  The product plan is explicit that an administrator should read
    //  "Developers may log in to Development Computers", not a rule id and a
    //  join table.  Rendering lives here, beside the evaluation, so the sentence
    //  and the behavior cannot drift apart.
    // -----------------------------------------------------------------------

    /**
     * Render a rule as an English sentence.
     *
     * @param db     the database connection
     * @param ruleId the rule
     * @return the sentence
     * @throws Exception on database error
     */
    public static String sentence(Connection db, Integer ruleId) throws Exception {
        Record rule = db.fetchOne("select * from access_rule where access_rule_id = ?", ruleId);
        if (rule == null)
            return "";

        String subjects = joinPhrases(subjectNames(db, ruleId), "Nobody");
        String targets  = joinPhrases(targetNames(db, ruleId), "no computers");
        String verb;
        switch (rule.getString("permission")) {
            case DENY:  verb = "may not log in to";   break;
            case SUDO:  verb = "may use sudo on";     break;
            default:    verb = "may log in to";       break;
        }

        String s = subjects + " " + verb + " " + targets;
        if (!Boolean.TRUE.equals(rule.getBoolean("enabled")))
            s = s + "  (turned off)";
        return s;
    }

    /**
     * The names this rule's subjects resolve to.
     *
     * @param db     the database connection
     * @param ruleId the rule
     * @return display names
     * @throws Exception on database error
     */
    public static List<String> subjectNames(Connection db, Integer ruleId) throws Exception {
        List<String> names = new ArrayList<>();
        for (Record s : db.fetchAll("select subject_type, subject_id from access_rule_subject"
                                    + " where access_rule_id = ?", ruleId)) {
            String type = s.getString("subject_type");
            Integer id  = s.getInt("subject_id");
            if ("ALL_USERS".equals(type)) {
                names.add("Everyone");
            } else if ("USER".equals(type)) {
                Record u = db.fetchOne("select username from sd_user where user_id = ?", id);
                names.add(u == null ? "a deleted user" : u.getString("username"));
            } else if ("GROUP".equals(type)) {
                Record g = db.fetchOne("select name from sd_group where group_id = ?", id);
                names.add(g == null ? "a deleted group" : g.getString("name"));
            }
        }
        return names;
    }

    /**
     * The names this rule's targets resolve to.
     *
     * @param db     the database connection
     * @param ruleId the rule
     * @return display names
     * @throws Exception on database error
     */
    public static List<String> targetNames(Connection db, Integer ruleId) throws Exception {
        List<String> names = new ArrayList<>();
        for (Record t : db.fetchAll("select target_type, target_id from access_rule_target"
                                    + " where access_rule_id = ?", ruleId)) {
            String type = t.getString("target_type");
            Integer id  = t.getInt("target_id");
            if ("ALL_COMPUTERS".equals(type)) {
                names.add("all computers");
            } else if ("COMPUTER".equals(type)) {
                Record c = db.fetchOne("select hostname from computer where computer_id = ?", id);
                names.add(c == null ? "a removed computer" : c.getString("hostname"));
            } else if ("COMPUTER_GROUP".equals(type)) {
                Record g = db.fetchOne("select name from computer_group where computer_group_id = ?", id);
                names.add(g == null ? "a deleted computer group" : g.getString("name"));
            }
        }
        return names;
    }

    /**
     * Join names into a readable phrase: "a", "a and b", "a, b and c".
     */
    private static String joinPhrases(List<String> names, String empty) {
        if (names.isEmpty())
            return empty;
        if (names.size() == 1)
            return names.get(0);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < names.size(); i++) {
            if (i > 0)
                sb.append(i == names.size() - 1 ? " and " : ", ");
            sb.append(names.get(i));
        }
        return sb.toString();
    }

    /**
     * Explain why a user can or cannot log into a computer.
     * <br><br>
     * Answering "why" matters more than answering "whether": an administrator
     * looking at an unexpected denial needs to know which rule produced it, and
     * default-deny produces no rule at all -- which is the single most confusing
     * outcome unless it is stated.
     *
     * @param db         the database connection
     * @param userId     the user
     * @param computerId the computer
     * @return a sentence explaining the outcome
     * @throws Exception on database error
     */
    public static String explain(Connection db, Integer userId, Integer computerId) throws Exception {
        Record u = db.fetchOne("select username, enabled from sd_user where user_id = ?", userId);
        if (u == null)
            return "No such user.";
        String name = u.getString("username");

        if (!Boolean.TRUE.equals(u.getBoolean("enabled")))
            return name + " is disabled, so cannot sign in anywhere.";

        Integer denyRule = firstMatchingRule(db, DENY, userId, computerId);
        if (denyRule != null)
            return name + " is blocked by a rule: " + sentence(db, denyRule);

        Integer loginRule = firstMatchingRule(db, LOGIN, userId, computerId);
        if (loginRule != null)
            return name + " is allowed by a rule: " + sentence(db, loginRule);

        return name + " has no rule granting access to this computer, so cannot sign in here.";
    }

    /**
     * The first enabled rule of a permission that grants a user access to a
     * computer, or null.
     */
    private static Integer firstMatchingRule(Connection db, String permission,
                                             Integer userId, Integer computerId) throws Exception {
        for (Record rule : db.fetchAll("select access_rule_id from access_rule"
                                       + " where permission = ? and enabled = true"
                                       + " order by access_rule_id", permission)) {
            Integer ruleId = rule.getInt("access_rule_id");
            if (!ruleAppliesTo(db, ruleId, computerId))
                continue;
            if (subjectsFor(db, permission, computerId).contains(userId))
                return ruleId;
        }
        return null;
    }
}
