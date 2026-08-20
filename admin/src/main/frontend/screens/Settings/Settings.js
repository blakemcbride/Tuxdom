/* global $$, Server, Utils */

'use strict';

(async function () {

    const WS = 'services/Settings';

    //  The three editable settings, each with its own Save button.  One Save
    //  for the whole screen would invite changing three unrelated things and
    //  then working out which one was refused.
    const FIELDS = [
        {id: 's-org',     key: 'organizationName'},
        {id: 's-offline', key: 'offline_cache_days'},
        {id: 's-stale',   key: 'stale_computer_days'},
        {id: 's-mfa',     key: 'mfa_requirement'}
    ];

    //  Version 2 plan section 29 wants the organization's authentication
    //  requirement readable in one line, so it is one choice rather than a row
    //  of independent switches.
    const MFA_CHOICES = [
        ['OPTIONAL',       'Optional -- only people who choose to enrol'],
        ['ADMINISTRATORS', 'Administrators must'],
        ['EVERYONE',       'Everyone must']
    ];

    function esc(s) {
        return String(s === null || s === undefined ? '' : s)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    }

    function ageText(hours) {
        if (hours === undefined || hours === null || hours < 0)
            return 'at an unknown time';
        if (hours < 1)  return 'less than an hour ago';
        if (hours < 48) return hours + (hours === 1 ? ' hour ago' : ' hours ago');
        const d = Math.floor(hours / 24);
        return d + (d === 1 ? ' day ago' : ' days ago');
    }

    function sizeText(bytes) {
        if (!bytes)
            return '';
        const mb = bytes / (1024 * 1024);
        return mb >= 1 ? mb.toFixed(1) + ' MB' : Math.round(bytes / 1024) + ' KB';
    }

    //  Read-only rows carry the sentence that says why they are the way they
    //  are.  A setting an administrator cannot change is much less irritating
    //  when the screen explains itself instead of just refusing.
    function renderRows(elementId, rows) {
        let html = '';
        rows.forEach(function (r) {
            html += '<div class="tux-detail-row">'
                  +   '<div class="tux-detail-k">' + esc(r.label) + '</div>'
                  +   '<div>' + esc(r.value)
                  +     (r.note ? '<div class="tux-muted">' + esc(r.note) + '</div>' : '')
                  +   '</div>'
                  + '</div>';
        });
        document.getElementById(elementId).innerHTML = html;
    }

    async function save(field) {
        const msg = document.getElementById(field.id + '-msg');
        msg.textContent = 'Saving...';
        const res = await Server.call(WS, 'update', {key: field.key, value: $$(field.id).getValue()});
        if (res._Success) {
            msg.textContent = 'Saved.';
            setTimeout(function () { msg.textContent = ''; }, 4000);
            //  The offline window travels in the policy snapshot, so say when a
            //  change still has to reach the computers rather than leaving an
            //  administrator wondering whether it took.
            if (field.key === 'offline_cache_days')
                Utils.showMessage('Saved', 'Computers will pick this up at their next check-in.');
        } else {
            msg.textContent = '';
            Utils.showMessage('Not changed',
                              res._ErrorMessage || 'The setting was not changed.');
        }
    }

    function valueOf(rows, key) {
        for (let i = 0; i < rows.length; i++)
            if (rows[i].key === key)
                return rows[i].value;
        return '';
    }

    async function load() {
        //  The drop-down is populated before the values are applied, because a
        //  setValue for a choice that is not in the list yet silently does
        //  nothing and the screen then shows the wrong requirement.
        const mfa = $$('s-mfa');
        mfa.clear();
        MFA_CHOICES.forEach(function (c) {
            mfa.add(c[0], c[1]);
        });

        const res = await Server.call(WS, 'list', {});
        if (!res._Success) {
            Utils.showMessage('Error', res._ErrorMessage || 'Could not read the settings.');
            return;
        }

        FIELDS.forEach(function (f) {
            $$(f.id).setValue(valueOf(res.editable, f.key));
        });

        renderRows('s-readonly', res.readOnly);
        renderRows('s-filebacked', res.fileBacked);
        document.getElementById('s-configfile').textContent = res.configFile;

        const b = res.backup;
        const bEl = document.getElementById('s-backup');
        if (b && b.known) {
            let html = 'Last backup ' + esc(ageText(b.ageHours)) + '.';
            if (b.sizeBytes)
                html += ' ' + esc(sizeText(b.sizeBytes)) + '.';
            html += '<div class="tux-muted">' + esc(b.path) + '</div>';
            if (!b.signingKeyIncluded)
                html += '<div class="tux-warn">That backup did not include the policy signing key. '
                      + 'Restoring it would require every computer to re-enroll.</div>';
            bEl.innerHTML = html;
        } else {
            //  Worth saying at length: this server holds every account and the
            //  one key that signs policy for every computer.
            bEl.innerHTML = '<div class="tux-warn">This server has no record of ever being backed up.</div>'
                          + '<div class="tux-muted">It holds every account and the key that signs '
                          + 'policy for every computer. On the server run: '
                          + '<code>tuxdom-server backup</code></div>';
        }
    }

    FIELDS.forEach(function (f) {
        $$(f.id + '-save').onclick(function () { save(f); });
    });

    await load();

})();
