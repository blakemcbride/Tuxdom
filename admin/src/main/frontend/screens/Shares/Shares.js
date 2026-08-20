/* global $$, Utils, Server */

'use strict';

(async function () {

    let shares = [];
    let current = null;

    function esc(s) {
        return String(s === null || s === undefined ? '' : s)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    async function loadComputers(dd) {
        const r = await Server.call('services/Computers', 'list');
        dd.clear();
        dd.add('', '(select)');
        for (const c of (r.computers || [])) {
            if (c.enabled !== false)
                dd.add(String(c.computerId), c.hostname);
        }
    }

    //  The findings come first: a share that is doing nothing, or is offered by
    //  a machine that has gone quiet, is the thing an administrator most needs
    //  to see and the thing they would otherwise never look for.
    async function loadHealth() {
        const r = await Server.call('services/FileShares', 'health');
        if (!r._Success) {
            document.getElementById('sh-health').innerHTML = '';
            return;
        }
        const f = r.findings || [];
        document.getElementById('sh-health').innerHTML = f.length === 0 ? ''
            : f.map(function (x) {
                return '<div class="' + (x.severity === 'serious' ? 'portal-warn' : 'tux-attention') + '">'
                     + esc(x.sentence) + '</div>';
              }).join('');
    }

    async function load() {
        const r = await Server.call('services/FileShares', 'list');
        if (!r._Success)
            return;
        shares = r.shares || [];
        document.getElementById('sh-count').textContent =
            shares.length + (shares.length === 1 ? ' share' : ' shares');

        document.getElementById('sh-list').innerHTML = shares.length === 0
            ? '<p class="portal-note">Nothing is shared yet.</p>'
            : shares.map(function (s) {
                const mounts = (s.mountedOn || []).map(function (m) {
                    return esc(m.hostname) + ':' + esc(m.mountPoint);
                }).join(', ');
                return '<div class="portal-row">'
                     + '<div class="portal-row-main">' + esc(s.name)
                     + ' <span class="portal-tag">' + esc(s.hostname) + '</span>'
                     + ' <span class="portal-tag">' + esc(s.security) + '</span></div>'
                     //  The sentence the server composes, not one assembled
                     //  here: what a share allows should read the same in the
                     //  console, the audit log, and the API.
                     + '<div class="portal-row-sub">' + esc(s.sentence) + '</div>'
                     + '<div class="portal-row-sub">' + esc(s.localPath)
                     + (mounts ? ' &rarr; ' + mounts : ' &mdash; not used anywhere yet') + '</div>'
                     + '<button class="portal-link" data-perm="' + s.fileShareId + '">Permissions</button>'
                     + '<button class="portal-link" data-mount="' + s.fileShareId + '" style="right:6rem">Use it</button>'
                     + '<button class="portal-link" data-del="' + s.fileShareId + '" style="right:11rem">Stop sharing</button>'
                     + '</div>';
              }).join('');

        for (const b of document.querySelectorAll('#sh-list [data-perm]'))
            b.onclick = function () { openPermissions(Number(this.getAttribute('data-perm'))); };
        for (const b of document.querySelectorAll('#sh-list [data-mount]'))
            b.onclick = function () { openMount(Number(this.getAttribute('data-mount'))); };
        for (const b of document.querySelectorAll('#sh-list [data-del]')) {
            b.onclick = function () {
                const id = Number(this.getAttribute('data-del'));
                const s = shares.find(function (x) { return x.fileShareId === id; });
                Utils.yesNo('Stop sharing', 'Stop sharing "' + (s ? s.name : '') + '"?  Computers using'
                          + ' it will lose it at their next check-in.', async function () {
                    await Server.call('services/FileShares', 'remove', { fileShareId: id });
                    await refresh();
                });
            };
        }
        await loadHealth();
    }

    async function refresh() { await load(); }

    $$('sh-refresh').onclick(refresh);

    $$('sh-new').onclick(async function () {
        await loadComputers($$('sh-computer'));
        $$('sh-path').clear();
        $$('sh-name').clear();
        Utils.popup_open('sh-new-popup');
    });
    $$('sh-cancel').onclick(function () { Utils.popup_close('sh-new-popup'); });

    $$('sh-create').onclick(async function () {
        const r = await Server.call('services/FileShares', 'create', {
            computerId: Number($$('sh-computer').getValue()),
            name: $$('sh-name').getValue(),
            localPath: $$('sh-path').getValue()
        });
        if (r._Success) {
            Utils.popup_close('sh-new-popup');
            await refresh();
        } else {
            //  The server's refusals are written for the person reading them --
            //  "/etc and everything in it cannot be shared" -- so they are shown
            //  unchanged rather than replaced with something generic.
            Utils.showMessage('Share a directory', r._ErrorMessage || 'That was not accepted.');
        }
    });

    async function openPermissions(id) {
        current = shares.find(function (s) { return s.fileShareId === id; });
        if (!current)
            return;
        document.getElementById('sh-perm-for').textContent = current.name + ' on ' + current.hostname;
        drawPermissions();

        const dd = $$('sh-subject');
        dd.clear();
        dd.add('EVERYONE:', 'Everyone');
        const u = await Server.call('services/Users', 'list');
        for (const x of (u.users || []))
            dd.add('USER:' + x.userId, 'User: ' + x.username);
        const g = await Server.call('services/Groups', 'list');
        for (const x of (g.groups || []))
            dd.add('GROUP:' + x.groupId, 'Group: ' + x.name);

        const a = $$('sh-access');
        a.clear();
        a.add('READ', 'Read only');
        a.add('WRITE', 'Read and write');
        a.add('NONE', 'No access');
        Utils.popup_open('sh-perm-popup');
    }

    function drawPermissions() {
        const p = (current && current.permissions) || [];
        document.getElementById('sh-perm-list').innerHTML = p.length === 0
            ? '<p class="portal-note">Nobody yet, so nobody can use it.</p>'
            : p.map(function (x) {
                return '<div class="portal-row"><div class="portal-row-main">'
                     + esc(x.who) + ' &mdash; ' + esc(x.access.toLowerCase()) + '</div></div>';
              }).join('');
    }

    $$('sh-perm-add').onclick(async function () {
        const v = String($$('sh-subject').getValue() || '');
        const parts = v.split(':');
        const r = await Server.call('services/FileShares', 'setPermission', {
            fileShareId: current.fileShareId,
            subjectType: parts[0],
            subjectId: parts[1] ? Number(parts[1]) : null,
            access: $$('sh-access').getValue()
        });
        if (!r._Success) {
            Utils.showMessage('Permissions', r._ErrorMessage || 'That was not accepted.');
            return;
        }
        await load();
        current = shares.find(function (s) { return s.fileShareId === current.fileShareId; });
        drawPermissions();
    });
    $$('sh-perm-done').onclick(function () { Utils.popup_close('sh-perm-popup'); });

    async function openMount(id) {
        current = shares.find(function (s) { return s.fileShareId === id; });
        if (!current)
            return;
        document.getElementById('sh-mount-for').textContent = current.name + ' on ' + current.hostname;
        await loadComputers($$('sh-mount-computer'));
        $$('sh-mount-at').clear();
        Utils.popup_open('sh-mount-popup');
    }

    $$('sh-mount-add').onclick(async function () {
        const r = await Server.call('services/FileShares', 'mount', {
            fileShareId: current.fileShareId,
            computerId: Number($$('sh-mount-computer').getValue()),
            mountPoint: $$('sh-mount-at').getValue()
        });
        if (!r._Success) {
            Utils.showMessage('Use it on a computer', r._ErrorMessage || 'That was not accepted.');
            return;
        }
        Utils.popup_close('sh-mount-popup');
        await refresh();
    });
    $$('sh-mount-done').onclick(function () { Utils.popup_close('sh-mount-popup'); });

    await load();

})();
