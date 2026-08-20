/* global $$, Utils, Server, DateTimeUtils */

'use strict';

(async function () {

    let backups = [];
    let chosen = null;

    function esc(s) {
        return String(s === null || s === undefined ? '' : s)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function size(n) {
        return n > 1048576 ? (n / 1048576).toFixed(1) + ' MB'
             : n > 1024    ? Math.round(n / 1024) + ' KB'
                           : n + ' bytes';
    }

    async function load() {
        const r = await Server.call('services/Backups', 'list');
        backups = (r && r.backups) || [];
        document.getElementById('bk-count').textContent = (r && r.summary) || '';
        document.getElementById('bk-list').innerHTML = backups.length === 0
            ? '<p class="portal-note">' + esc((r && r.detail) || 'Nothing has been backed up yet.') + '</p>'
            : backups.map(function (b) {
                return '<div class="portal-row">'
                     + '<div class="portal-row-main">' + esc(b.name) + '</div>'
                     + '<div class="portal-row-sub">' + esc(DateTimeUtils.formatDate(b.when))
                     + ', ' + esc(size(b.bytes)) + '</div>'
                     + '<button class="portal-link" data-verify="' + esc(b.name) + '">What is in it</button>'
                     + '<button class="portal-link" data-restore="' + esc(b.name) + '" style="right:8rem">Restore</button>'
                     + '</div>';
              }).join('');

        for (const b of document.querySelectorAll('#bk-list [data-verify]'))
            b.onclick = function () { verify(this.getAttribute('data-verify')); };
        for (const b of document.querySelectorAll('#bk-list [data-restore]'))
            b.onclick = function () { askRestore(this.getAttribute('data-restore')); };
    }

    function warningsHtml(list) {
        return (list || []).map(function (w) {
            return '<div class="portal-warn">' + esc(w) + '</div>';
        }).join('');
    }

    //  Reading the manifest is the point of this screen.  A backup missing the
    //  signing key restores cleanly and strands every enrolled computer; one
    //  missing the Kerberos master key restores to a realm nobody can open.
    //  Neither is visible any other way.
    async function verify(name) {
        const r = await Server.call('services/Backups', 'verify', { name: name });
        document.getElementById('bk-verify-name').textContent = name;
        document.getElementById('bk-warnings').innerHTML = warningsHtml(r && r.warnings);
        document.getElementById('bk-manifest').textContent =
            (r && r.manifest) || 'That backup could not be read.';
        Utils.popup_open('bk-verify-popup');
    }
    $$('bk-verify-close').onclick(function () { Utils.popup_close('bk-verify-popup'); });

    async function askRestore(name) {
        chosen = name;
        //  Verified first, so the warnings appear BEFORE the decision rather
        //  than after it.
        const r = await Server.call('services/Backups', 'verify', { name: name });
        document.getElementById('bk-restore-name').textContent = name;
        document.getElementById('bk-restore-warnings').innerHTML = warningsHtml(r && r.warnings);
        $$('bk-restore-confirm').clear().focus();
        Utils.popup_open('bk-restore-popup');
    }
    $$('bk-restore-cancel').onclick(function () { Utils.popup_close('bk-restore-popup'); });

    $$('bk-restore-go').onclick(async function () {
        const typed = $$('bk-restore-confirm').getValue();
        if (typed !== chosen) {
            Utils.showMessage('Restore', 'Type the backup\'s name exactly to confirm.');
            return;
        }
        const r = await Server.call('services/Backups', 'restore',
                                    { name: chosen, confirm: typed });
        Utils.popup_close('bk-restore-popup');
        if (r && r._Success) {
            //  Said plainly rather than left to be discovered: this session is
            //  already invalid, because the database behind it has been
            //  replaced.
            Utils.showMessage('Restore',
                'The server was restored from ' + esc(chosen) + '.  It must be restarted, and'
              + ' everyone has been signed out.');
        } else {
            Utils.showMessage('Restore', (r && r._ErrorMessage) || 'The restore did not run.');
        }
    });

    $$('bk-now').onclick(async function () {
        const r = await Server.call('services/Backups', 'backupNow');
        if (r && r._Success && r.ok)
            await load();
        else
            Utils.showMessage('Back up now', (r && (r.output || r._ErrorMessage)) || 'The backup failed.');
    });

    $$('bk-refresh').onclick(load);

    await load();

})();
