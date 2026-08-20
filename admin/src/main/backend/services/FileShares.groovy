package services

import com.tuxdom.Settings as SysSettings
import com.tuxdom.audit.Audit
import com.tuxdom.auth.AdminRoles
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import org.kissweb.restServer.ProcessServlet

/**
 * Shared directories.
 *
 * One machine offers a directory under a name; other machines mount it wherever
 * they like; who may read or write is decided here, per person, per group, or
 * for everyone.
 *
 * The refusals in this file matter more than the creations.  Every one of them
 * is a way to destroy a machine remotely or to hand the organization's files to
 * everybody, and they are refused HERE -- on the server -- rather than in the
 * agent, so that an agent which is behind, or a machine somebody has tampered
 * with, cannot be talked into doing them.
 */
class FileShares {

    /*  Paths that must never be exported.  Sharing / or /etc read-write hands
     *  over the machine; the rest are kernel or product state where a network
     *  filesystem makes no sense at all. */
    private static final List<String> REFUSED_EXPORTS = [
        '/', '/etc', '/boot', '/dev', '/proc', '/sys', '/run', '/usr', '/var/lib/tuxdom'
    ]

    /*  Mount points that would break the machine they are on.  Mounting over
     *  /usr or /etc bricks a computer remotely and needs a rescue disk. */
    private static final List<String> REFUSED_MOUNTS = [
        '/', '/etc', '/boot', '/dev', '/proc', '/sys', '/usr', '/var', '/bin', '/sbin', '/lib', '/lib64'
    ]

    /**
     * Every share, with who may use it, as sentences.
     */
    void list(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.VIEW)
        JSONArray rows = new JSONArray()
        for (Record s : db.fetchAll('''select f.*, c.hostname
                                         from file_share f
                                         join computer c on c.computer_id = f.computer_id
                                        order by c.hostname, f.name''')) {
            JSONObject o = new JSONObject()
            int id = s.getInt('file_share_id')
            o.put('fileShareId', id)
            o.put('name', s.getString('name'))
            o.put('hostname', s.getString('hostname'))
            o.put('localPath', s.getString('local_path'))
            o.put('enabled', s.getBoolean('enabled'))
            o.put('security', s.getString('security'))
            o.put('permissions', permissionsOf(db, id))
            o.put('sentence', sentenceFor(db, id, s.getString('name'), s.getString('hostname')))
            o.put('mountedOn', mountsOf(db, id))
            rows.put(o)
        }
        outjson.put('shares', rows)
    }

    /**
     * Offer a directory.
     */
    void create(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        String actor = servlet.getUserData().getUsername()
        Integer computerId = injson.getInt('computerId')
        String name = (injson.getString('name', '') ?: '').trim()
        String path = (injson.getString('localPath', '') ?: '').trim()

        //  Shares are exported sec=krb5p and there is deliberately no sec=sys
        //  fallback, because falling back would silently turn per-user
        //  permissions into per-machine trust.  So without a realm a share is
        //  not merely degraded -- nothing can mount it at all.
        //
        //  Refused here rather than left to fail on the machines, because the
        //  failure there is an RPC/GSS error on the importer that names
        //  something other than the cause.  An administrator would have a
        //  share that looks correct in the console, a correct export on disk,
        //  correct ACLs, and no way to reach any of it.
        if (com.tuxdom.auth.Kerberos.realm(db) == null)
            throw new Exception('Shared directories need Kerberos, and no realm has been created yet.  '
                              + 'Create the realm first; then this share can be exported so that '
                              + 'permissions apply to each person rather than to their computer.')

        Record c = db.fetchOne('select hostname, enabled from computer where computer_id = ?', computerId)
        if (c == null)
            throw new Exception('No such computer.')
        if (!Boolean.TRUE.equals(c.getBoolean('enabled')))
            throw new Exception('That computer is disabled and cannot offer a share.')

        //  The name ends up in unit names and paths, so it is deliberately
        //  narrow rather than escaped everywhere it is used later.
        if (!(name ==~ /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/))
            throw new Exception('A share name may use letters, digits, dot, hyphen and underscore.')
        checkExportPath(path)

        if (db.fetchOne('select file_share_id from file_share where computer_id = ? and name = ?',
                        computerId, name) != null) {
            throw new Exception('"' + name + '" is already shared by that computer.')
        }

        Record r = db.newRecord('file_share')
        r.set('computer_id', computerId)
        r.set('name', name)
        r.set('local_path', path)
        r.set('comment', injson.getString('comment', null))
        r.addRecord()
        int id = db.fetchOne('select file_share_id from file_share where computer_id = ? and name = ?',
                             computerId, name).getInt('file_share_id')

        SysSettings.bumpPolicyVersion(db)
        Audit.admin(db, Audit.COMPUTER_MODIFIED, actor, 'COMPUTER', c.getString('hostname'),
                    'now shares ' + path + ' as "' + name + '"')
        outjson.put('fileShareId', id)
    }

    /**
     * Say what one person, one group, or everyone may do with a share.
     */
    void setPermission(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_ACCESS)
        String actor = servlet.getUserData().getUsername()
        int shareId = injson.getInt('fileShareId')
        String type = (injson.getString('subjectType', '') ?: '').toUpperCase()
        Integer subjectId = injson.has('subjectId') ? injson.getInt('subjectId') : null
        String access = (injson.getString('access', '') ?: '').toUpperCase()

        Record s = db.fetchOne('select * from file_share where file_share_id = ?', shareId)
        if (s == null)
            throw new Exception('No such share.')
        if (!(type in ['USER', 'GROUP', 'EVERYONE']))
            throw new Exception('A permission applies to a user, a group, or everyone.')
        if (!(access in ['NONE', 'READ', 'WRITE']))
            throw new Exception('Access is none, read, or write.')
        if (type != 'EVERYONE' && subjectId == null)
            throw new Exception('Say which user or group.')

        //  Two statements, because one cannot be written with a null parameter.
        //
        //  The single-query version passed the id twice -- "(subject_id = ? or
        //  (subject_id is null and ? is null))" -- and PostgreSQL cannot infer
        //  the type of an untyped null placeholder, so it failed.  It failed
        //  ONLY for EVERYONE, the one case where the id is null, so every
        //  "everyone may read this" was quietly not applied and the caller saw
        //  a refusal with nothing naming the cause.
        if (subjectId == null) {
            db.execute('delete from file_share_permission where file_share_id = ?'
                     + ' and subject_type = ? and subject_id is null', shareId, type)
        } else {
            db.execute('delete from file_share_permission where file_share_id = ?'
                     + ' and subject_type = ? and subject_id = ?', shareId, type, subjectId)
        }

        Record p = db.newRecord('file_share_permission')
        p.set('file_share_id', shareId)
        p.set('subject_type', type)
        p.set('subject_id', type == 'EVERYONE' ? null : subjectId)
        p.set('access', access)
        p.addRecord()

        SysSettings.bumpPolicyVersion(db)
        Audit.admin(db, Audit.ACCESS_RULE_CREATED, actor, 'SHARE', s.getString('name'),
                    describe(db, type, subjectId, access))
        outjson.put('ok', true)
    }

    /**
     * Put a share on a computer, at a path of that computer's choosing.
     */
    void mount(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        String actor = servlet.getUserData().getUsername()
        int shareId = injson.getInt('fileShareId')
        Integer computerId = injson.getInt('computerId')
        String at = (injson.getString('mountPoint', '') ?: '').trim()

        Record s = db.fetchOne('select * from file_share where file_share_id = ?', shareId)
        if (s == null)
            throw new Exception('No such share.')
        Record c = db.fetchOne('select hostname from computer where computer_id = ?', computerId)
        if (c == null)
            throw new Exception('No such computer.')
        checkMountPoint(at)

        //  A machine mounting its own export is a loop that hangs the machine.
        if (s.getInt('computer_id') == computerId)
            throw new Exception('That computer is the one offering this share.')

        if (db.fetchOne('select file_share_mount_id from file_share_mount where computer_id = ? and mount_point = ?',
                        computerId, at) != null) {
            throw new Exception('Something is already mounted there on that computer.')
        }

        Record m = db.newRecord('file_share_mount')
        m.set('file_share_id', shareId)
        m.set('computer_id', computerId)
        m.set('mount_point', at)
        m.set('read_only', injson.getBoolean('readOnly', false))
        m.addRecord()

        SysSettings.bumpPolicyVersion(db)
        Audit.admin(db, Audit.COMPUTER_MODIFIED, actor, 'COMPUTER', c.getString('hostname'),
                    'mounts "' + s.getString('name') + '" at ' + at)
        outjson.put('ok', true)
    }

    /**
     * Stop offering a share.
     */
    void remove(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        String actor = servlet.getUserData().getUsername()
        Record s = db.fetchOne('select * from file_share where file_share_id = ?',
                               injson.getInt('fileShareId'))
        if (s == null)
            throw new Exception('No such share.')
        String name = s.getString('name')
        //  Mounts cascade.  The agents unmount at their next check-in; one that
        //  is busy reports rather than forcing, because pulling a filesystem
        //  out from under a running program loses work.
        s.delete()
        SysSettings.bumpPolicyVersion(db)
        Audit.admin(db, Audit.COMPUTER_MODIFIED, actor, 'SHARE', name, 'share withdrawn')
        outjson.put('ok', true)
    }

    /* --------------------------------------------------------------- helpers */

    private static void checkExportPath(String path) {
        if (!path.startsWith('/') || path.contains('..'))
            throw new Exception('Give an absolute path with no ".." in it.')
        String p = path.length() > 1 && path.endsWith('/') ? path[0..-2] : path
        for (String bad : REFUSED_EXPORTS) {
            if (p == bad || (bad != '/' && p.startsWith(bad + '/')))
                throw new Exception('"' + bad + '" and everything in it cannot be shared.')
        }
    }

    private static void checkMountPoint(String at) {
        if (!at.startsWith('/') || at.contains('..'))
            throw new Exception('Give an absolute path with no ".." in it.')
        String p = at.length() > 1 && at.endsWith('/') ? at[0..-2] : at
        for (String bad : REFUSED_MOUNTS) {
            if (p == bad)
                throw new Exception('Mounting over "' + bad + '" would break that computer.')
        }
        if (p.startsWith('/var/lib/tuxdom'))
            throw new Exception('That is the agent\'s own state directory.')
    }

    private static JSONArray permissionsOf(Connection db, int shareId) throws Exception {
        JSONArray arr = new JSONArray()
        for (Record p : db.fetchAll('select * from file_share_permission where file_share_id = ?', shareId)) {
            JSONObject o = new JSONObject()
            o.put('subjectType', p.getString('subject_type'))
            o.put('subjectId', p.getInt('subject_id'))
            o.put('access', p.getString('access'))
            o.put('who', nameOf(db, p.getString('subject_type'), p.getInt('subject_id')))
            arr.put(o)
        }
        return arr
    }

    private static JSONArray mountsOf(Connection db, int shareId) throws Exception {
        JSONArray arr = new JSONArray()
        for (Record m : db.fetchAll('''select m.*, c.hostname from file_share_mount m
                                         join computer c on c.computer_id = m.computer_id
                                        where m.file_share_id = ?''', shareId)) {
            JSONObject o = new JSONObject()
            o.put('hostname', m.getString('hostname'))
            o.put('mountPoint', m.getString('mount_point'))
            o.put('readOnly', m.getBoolean('read_only'))
            arr.put(o)
        }
        return arr
    }

    private static String nameOf(Connection db, String type, Integer id) throws Exception {
        if (type == 'EVERYONE')
            return 'everyone'
        if (id == null)
            return '?'
        Record r = type == 'USER'
            ? db.fetchOne('select username as n from sd_user where user_id = ?', id)
            : db.fetchOne('select name as n from sd_group where group_id = ?', id)
        return r == null ? 'a deleted ' + type.toLowerCase() : r.getString('n')
    }

    private static String describe(Connection db, String type, Integer id, String access) throws Exception {
        String who = nameOf(db, type, id)
        return access == 'NONE' ? who + ' may not use it'
             : access == 'READ' ? who + ' may read it'
                                : who + ' may read and write it'
    }

    /**  What the share allows, in one sentence an administrator can check. */
    private static String sentenceFor(Connection db, int shareId, String name, String host) throws Exception {
        List<String> parts = []
        for (Record p : db.fetchAll('select * from file_share_permission where file_share_id = ?', shareId))
            parts.add(describe(db, p.getString('subject_type'), p.getInt('subject_id'), p.getString('access')))
        return parts.isEmpty()
            ? '"' + name + '" on ' + host + ' is shared with nobody yet'
            : '"' + name + '" on ' + host + ': ' + parts.join('; ')
    }
    /**
     * What is wrong with the shares, in sentences.
     *
     * Section 9 of the shares plan: the failure modes worth designing for are
     * the ones whose symptom points somewhere else.  A share offered by a
     * computer that has stopped checking in is not "a permissions problem"; a
     * mount configured onto a disabled machine is not "a network problem".
     */
    void health(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.VIEW)
        JSONArray findings = new JSONArray()

        //  A share nobody mounts is exported to nobody.  Not broken -- the
        //  agent does exactly that deliberately -- but an administrator who
        //  created it and walked away should be told it is doing nothing.
        for (Record r : db.fetchAll("""select f.name, c.hostname
                                         from file_share f
                                         join computer c on c.computer_id = f.computer_id
                                        where f.enabled = true
                                          and not exists (select 1 from file_share_mount m
                                                           where m.file_share_id = f.file_share_id
                                                             and m.enabled = true)""")) {
            findings.put(f('SHARE_UNUSED', 'information',
                '"' + r.getString('name') + '" on ' + r.getString('hostname')
              + ' is shared but nobody mounts it, so it is exported to nobody.'))
        }

        //  A share with no permissions grants nothing to anybody, which is
        //  almost never what was meant.
        for (Record r : db.fetchAll("""select f.name, c.hostname
                                         from file_share f
                                         join computer c on c.computer_id = f.computer_id
                                        where f.enabled = true
                                          and not exists (select 1 from file_share_permission p
                                                           where p.file_share_id = f.file_share_id)""")) {
            findings.put(f('SHARE_NO_PERMISSIONS', 'attention',
                '"' + r.getString('name') + '" on ' + r.getString('hostname')
              + ' has no permissions set, so nobody can use it.'))
        }

        //  An exporter that has stopped checking in cannot have applied
        //  anything recently -- and its shares will fail in a way that looks
        //  like the network.
        for (Record r : db.fetchAll("""select distinct c.hostname
                                         from file_share f
                                         join computer c on c.computer_id = f.computer_id
                                        where f.enabled = true
                                          and (c.enabled = false
                                               or c.last_checkin is null
                                               or c.last_checkin < CURRENT_TIMESTAMP - interval '1 day')""")) {
            findings.put(f('EXPORTER_SILENT', 'serious',
                r.getString('hostname') + ' offers shares but has not checked in for over a day,'
              + ' so what it is actually serving is unknown.'))
        }

        //  A mount pointed at a machine that is gone.
        for (Record r : db.fetchAll("""select c.hostname, m.mount_point
                                         from file_share_mount m
                                         join computer c on c.computer_id = m.computer_id
                                        where m.enabled = true
                                          and (c.enabled = false
                                               or c.last_checkin is null
                                               or c.last_checkin < CURRENT_TIMESTAMP - interval '1 day')""")) {
            findings.put(f('IMPORTER_SILENT', 'attention',
                r.getString('hostname') + ' is configured to mount something at '
              + r.getString('mount_point') + ' but has not checked in for over a day.'))
        }

        outjson.put('findings', findings)
        outjson.put('ok', findings.length() == 0)
        outjson.put('summary', findings.length() == 0
            ? 'Every share is offered by a computer that is reporting in, and every one is usable.'
            : findings.length() + ' thing(s) need attention.')
    }

    private static JSONObject f(String code, String severity, String sentence) {
        JSONObject o = new JSONObject()
        o.put('code', code)
        o.put('severity', severity)
        o.put('sentence', sentence)
        return o
    }

    /**
     * The shares this person can use, and where to find them.
     *
     * Self-service, because the question "where is that shared folder?" is one
     * an employee should be able to answer without opening a ticket.  It lists
     * only shares whose permissions actually name them -- directly, or through
     * a group they are in, or by an EVERYONE rule -- and never anybody else's.
     */
    void mine(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int userId = servlet.getUserData().getUserId()
        JSONArray arr = new JSONArray()

        for (Record s : db.fetchAll("""select distinct f.file_share_id, f.name, c.hostname
                                         from file_share f
                                         join computer c on c.computer_id = f.computer_id
                                         join file_share_permission p on p.file_share_id = f.file_share_id
                                        where f.enabled = true
                                          and p.access <> 'NONE'
                                          and (p.subject_type = 'EVERYONE'
                                               or (p.subject_type = 'USER' and p.subject_id = ?)
                                               or (p.subject_type = 'GROUP' and p.subject_id in
                                                   (select group_id from user_group where user_id = ?)))
                                        order by f.name""", userId, userId)) {
            int id = s.getInt('file_share_id')

            //  An explicit NONE for this person beats everything, including an
            //  EVERYONE rule.  Applied here as well as in the ACL, so the list
            //  never advertises something they will then be refused.
            if (db.fetchOne("""select 1 from file_share_permission
                                where file_share_id = ? and subject_type = 'USER'
                                  and subject_id = ? and access = 'NONE'""", id, userId) != null)
                continue

            JSONObject o = new JSONObject()
            o.put('name', s.getString('name'))
            o.put('offeredBy', s.getString('hostname'))
            JSONArray where = new JSONArray()
            for (Record m : db.fetchAll("""select c.hostname, m.mount_point
                                             from file_share_mount m
                                             join computer c on c.computer_id = m.computer_id
                                            where m.file_share_id = ? and m.enabled = true
                                            order by c.hostname""", id)) {
                JSONObject w = new JSONObject()
                w.put('computer', m.getString('hostname'))
                w.put('at', m.getString('mount_point'))
                where.put(w)
            }
            o.put('availableAt', where)
            arr.put(o)
        }
        outjson.put('shares', arr)
    }

}
