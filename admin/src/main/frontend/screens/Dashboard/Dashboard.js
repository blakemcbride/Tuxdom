/* global Server, DateTimeUtils */

'use strict';

(async function () {

    const WS = 'services/Dashboard';

    function el(id) {
        return document.getElementById(id);
    }

    function setText(id, value) {
        el(id).textContent = (value === null || value === undefined) ? '-' : String(value);
    }

    function when(ts) {
        if (!ts)
            return '';
        try {
            return DateTimeUtils.formatDate(ts);
        } catch (e) {
            return String(ts);
        }
    }

    //  Event types are stored as constants so they cannot be mistyped in a
    //  filter; here they are turned back into something an administrator reads
    //  without having to learn the vocabulary.
    const PHRASES = {
        USER_CREATED:        'created user',
        USER_MODIFIED:       'edited user',
        USER_ENABLED:        'enabled user',
        USER_DISABLED:       'disabled user',
        USER_DELETED:        'deleted user',
        CREDENTIAL_RESET:    'reset the password for',
        GROUP_CREATED:       'created group',
        GROUP_MODIFIED:      'edited group',
        GROUP_DELETED:       'deleted group',
        MEMBERSHIP_CHANGED:  'changed membership of',
        COMPUTER_ENROLLED:   'enrolled computer',
        COMPUTER_ENABLED:    'enabled computer',
        COMPUTER_DISABLED:   'disabled computer',
        ENROLL_CODE_CREATED: 'created an enrollment code',
        CONSOLE_LOGIN:       'signed in',
        SUDO_GRANTED:        'granted sudo',
        SUDO_REVOKED:        'revoked sudo'
    };

    function sentence(e) {
        const verb = PHRASES[e.eventType] || e.eventType.toLowerCase().replace(/_/g, ' ');
        const target = e.targetId ? (' ' + e.targetId) : '';
        return (e.actorId || 'someone') + ' ' + verb + target;
    }

    const res = await Server.call(WS, 'summary');
    if (!res._Success)
        return;

    el('db-sub').textContent = res.organization || '';

    setText('db-users',     res.usersActive);
    setText('db-groups',    res.groups);
    //  Agent versions, as a short line rather than a chart: section 11.1 warns
    //  against dashboards full of statistics, and the only actionable form of
    //  this is "these are behind".
    (function () {
        const vs = res.agentVersions || [];
        if (!vs.length) {
            setText('db-agents', 'none yet');
        } else {
            setText('db-agents', vs.map(function (v) {
                return v.version + ' \u00d7' + v.computers + (v.behind ? ' (behind)' : '');
            }).join(', '));
        }
    })();

    (function () {
        const b = res.backup || {};
        if (!b.known) {
            setText('db-backup', 'never');
        } else if (b.ageHours === undefined || b.ageHours < 0) {
            setText('db-backup', b.when || 'unknown');
        } else if (b.ageHours < 48) {
            setText('db-backup', b.ageHours + (b.ageHours === 1 ? ' hour ago' : ' hours ago'));
        } else {
            const d = Math.floor(b.ageHours / 24);
            setText('db-backup', d + (d === 1 ? ' day ago' : ' days ago'));
        }
    })();

    setText('db-computers', res.computers);
    setText('db-online',    res.computersOnline);
    setText('db-failed',    res.failedLogins24h);

    setText('db-disabled',  res.usersDisabled);
    setText('db-admins',    res.admins);
    setText('db-sudoers',   res.sudoers);
    setText('db-cdisabled', res.computersDisabled);
    setText('db-cached',    res.computersWithCachedCredentials);
    setText('db-policy',    res.policyVersion);
    setText('db-schema',    res.schemaVersion);

    //  Attention items, or an explicit all-clear.  Showing nothing at all would
    //  be ambiguous -- an administrator could not tell "nothing wrong" from
    //  "this panel is broken".
    const box = el('db-attention');
    box.innerHTML = '';
    const items = res.attention || [];
    if (items.length === 0) {
        const d = document.createElement('div');
        d.className = 'tux-attention tux-none';
        d.textContent = 'Nothing needs attention.';
        box.appendChild(d);
    } else {
        for (const text of items) {
            const d = document.createElement('div');
            d.className = 'tux-attention';
            d.textContent = text;
            box.appendChild(d);
        }
    }

    const recent = el('db-recent');
    recent.innerHTML = '';
    const changes = res.recentChanges || [];
    if (changes.length === 0) {
        recent.textContent = 'No administrative changes recorded yet.';
    } else {
        for (const e of changes) {
            const row = document.createElement('div');
            row.className = 'tux-detail-row';

            const k = document.createElement('div');
            k.className = 'tux-detail-k';
            k.textContent = when(e.ts);

            const v = document.createElement('div');
            v.textContent = sentence(e);

            row.appendChild(k);
            row.appendChild(v);
            recent.appendChild(row);
        }
    }

})();
