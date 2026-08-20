/* global $$, Utils, Server, AGGrid, DateTimeUtils */

'use strict';

(async function () {

    const WS = 'services/Users';
    let rows = [];
    let selected = null;
    let detailUserId = null;

    function when(ts) {
        if (!ts)
            return 'never';
        try {
            return DateTimeUtils.formatDate(ts);
        } catch (e) {
            return String(ts);
        }
    }

    const columnDefs = [
        {headerName: 'Login name', field: 'username', width: 150},
        {headerName: 'Full name',  field: 'displayName', flex: 2},
        {headerName: 'Email',      field: 'email', flex: 2},
        {headerName: 'Status',     field: 'statusText', width: 110},
        {headerName: 'Admin',      field: 'adminText', width: 90},
        {headerName: 'uid',        field: 'uid', width: 120},
        {headerName: 'Last sign-in', field: 'lastAuthText', width: 170}
    ];
    const grid = new AGGrid('u-grid', columnDefs, 'userId');
    grid.show();

    function toolbarFor(row) {
        selected = row;
        const has = !!row;
        $$('u-open').enable(has);
        $$('u-password').enable(has);
        $$('u-delete').enable(has);
        //  Only one of enable/disable is ever the useful action, so the other is
        //  greyed rather than both being live and one being a no-op.
        $$('u-disable').enable(has && row.enabled);
        $$('u-enable').enable(has && !row.enabled);
    }

    //  setOnSelectionChanged is handed an ARRAY of selected rows, and
    //  setOnRowDoubleClicked is handed nothing at all -- so the selection is
    //  read back from the grid rather than assumed from an argument.
    grid.setOnSelectionChanged(function (selectedRows) {
        toolbarFor(selectedRows && selectedRows.length === 1 ? selectedRows[0] : null);
    });
    grid.setOnRowDoubleClicked(function () {
        const row = grid.getSelectedRow();
        toolbarFor(row);
        if (row)
            openDetail(row.userId);
    });

    async function refresh() {
        const res = await Server.call(WS, 'list', {search: $$('u-search').getValue()});
        if (!res._Success)
            return;
        rows = (res.users || []).map(function (u) {
            u.statusText   = u.enabled ? 'Active' : 'Disabled';
            u.adminText    = u.isAdmin ? 'Yes' : '';
            u.lastAuthText = when(u.lastAuth);
            return u;
        });
        grid.setRowData(rows);
        grid.clearSelection();
        toolbarFor(null);
        document.getElementById('u-count').textContent =
            rows.length + (rows.length === 1 ? ' user' : ' users');
    }

    //  Search as you type, debounced so each keystroke does not become a call.
    let searchTimer = null;
    $$('u-search').onChange(function () {
        if (searchTimer)
            clearTimeout(searchTimer);
        searchTimer = setTimeout(refresh, 250);
    });

    // ---------------------------------------------------------------- new --

    $$('u-new').onclick(function () {
        $$('nu-username').clear();
        $$('nu-display').clear();
        $$('nu-email').clear();
        $$('nu-password').clear();
        $$('nu-admin').setValue(false);
        Utils.popup_open('u-new-popup', 'nu-username');
    });

    $$('nu-cancel').onclick(function () {
        Utils.popup_close();
    });

    $$('nu-save').onclick(async function () {
        const username = ($$('nu-username').getValue() || '').trim();
        const password = $$('nu-password').getValue() || '';
        if (!username) {
            Utils.showMessage('Required', 'Enter a login name.');
            return;
        }
        if (password.length < 8) {
            Utils.showMessage('Password too short', 'Passwords must be at least 8 characters.');
            return;
        }
        const res = await Server.call(WS, 'create', {
            username:    username,
            displayName: $$('nu-display').getValue(),
            email:       $$('nu-email').getValue(),
            password:    password,
            isAdmin:     $$('nu-admin').getValue()
        });
        if (res._Success) {
            Utils.popup_close();
            Utils.toast.success('Created ' + username);
            await refresh();
        }
    });

    // ------------------------------------------------------------- detail --

    async function openDetail(userId) {
        const res = await Server.call(WS, 'get', {userId: userId});
        if (!res._Success)
            return;
        const u = res.user;
        detailUserId = u.userId;

        document.getElementById('ud-title').textContent = u.displayName || u.username;
        document.getElementById('ud-username').textContent = u.username;
        document.getElementById('ud-ids').textContent = u.uid + ' / ' + u.gid;
        document.getElementById('ud-lastauth').textContent = when(u.lastAuth);

        const status = document.getElementById('ud-status');
        status.textContent = (u.enabled ? 'Active' : 'Disabled')
                           + (u.hasPassword ? '' : ' — no password set, cannot sign in');
        status.className = u.enabled ? 'tux-ok' : 'tux-bad';

        $$('ud-display').setValue(u.displayName || '');
        $$('ud-email').setValue(u.email || '');
        $$('ud-notes').setValue(u.notes || '');
        $$('ud-admin').setValue(!!u.isAdmin);

        //  Group membership is the answer to "what can this person access", so
        //  it is edited here rather than on a separate screen.
        const box = document.getElementById('ud-groups');
        box.innerHTML = '';
        const groups = res.allGroups || [];
        if (groups.length === 0) {
            box.textContent = 'No groups exist yet.';
        } else {
            for (const g of groups) {
                const label = document.createElement('label');
                const cb = document.createElement('input');
                cb.type = 'checkbox';
                cb.checked = !!g.member;
                //  defaultChecked is what the save path diffs against.  Setting
                //  only .checked leaves it false, so removing someone from a
                //  group would read as "no change" and be silently discarded.
                cb.defaultChecked = !!g.member;
                cb.setAttribute('data-group-id', g.groupId);
                cb.style.marginRight = '8px';
                label.appendChild(cb);
                label.appendChild(document.createTextNode(g.name));
                box.appendChild(label);
            }
        }

        //  The "what can this person access" half of the question the user page
        //  exists to answer.
        const accessBox = document.getElementById('ud-access');
        accessBox.textContent = 'Checking...';
        const acc = await Server.call('services/Access', 'forUser', {userId: u.userId});
        accessBox.innerHTML = '';
        if (acc._Success) {
            const computers = acc.computers || [];
            if (computers.length === 0) {
                accessBox.textContent = u.enabled
                    ? 'No computer. No access rule grants this person login anywhere.'
                    : 'None — this account is disabled.';
                accessBox.className = 'tux-muted';
            } else {
                accessBox.className = '';
                for (const c of computers) {
                    const chip = document.createElement('span');
                    chip.className = 'tux-chip';
                    chip.textContent = c.hostname + (c.canSudo ? ' (sudo)' : '');
                    accessBox.appendChild(chip);
                }
            }
        } else {
            accessBox.textContent = 'Could not determine access.';
        }

        const act = document.getElementById('ud-activity');
        act.innerHTML = '';
        const activity = res.activity || [];
        if (activity.length === 0) {
            act.textContent = 'Nothing recorded yet.';
        } else {
            for (const a of activity.slice(0, 8)) {
                const d = document.createElement('div');
                d.textContent = when(a.ts) + '  —  ' + a.eventType
                              + (a.result === 'SUCCESS' ? '' : ' (' + a.result + ')')
                              + (a.detail ? '  ' + a.detail : '');
                act.appendChild(d);
            }
        }

        Utils.popup_open('u-detail-popup');
    }

    $$('u-open').onclick(function () {
        if (selected)
            openDetail(selected.userId);
    });

    $$('ud-close').onclick(function () {
        Utils.popup_close();
    });

    $$('ud-save').onclick(async function () {
        const res = await Server.call(WS, 'update', {
            userId:      detailUserId,
            displayName: $$('ud-display').getValue(),
            email:       $$('ud-email').getValue(),
            notes:       $$('ud-notes').getValue(),
            isAdmin:     $$('ud-admin').getValue()
        });
        if (!res._Success)
            return;

        //  Membership changes are applied one at a time so each produces its own
        //  audit event -- "added mary to accounting" is what an administrator
        //  needs to see later, not "user edited".
        const boxes = document.getElementById('ud-groups').querySelectorAll('input[type=checkbox]');
        for (const cb of boxes) {
            const groupId = Number(cb.getAttribute('data-group-id'));
            if (cb.checked !== cb.defaultChecked) {
                await Server.call(WS, 'setMembership', {
                    userId: detailUserId, groupId: groupId, member: cb.checked
                });
            }
        }

        Utils.popup_close();
        Utils.toast.success('Saved');
        await refresh();
    });

    // ------------------------------------------------------ enable/disable --

    $$('u-disable').onclick(function () {
        if (!selected)
            return;
        Utils.yesNo('Disable user',
            'Disable ' + selected.username + '? They will not be able to sign in to any computer.',
            async function () {
                const res = await Server.call(WS, 'setEnabled', {userId: selected.userId, enabled: false});
                if (res._Success) {
                    Utils.toast.success(selected.username + ' disabled');
                    await refresh();
                }
            });
    });

    $$('u-enable').onclick(async function () {
        if (!selected)
            return;
        const res = await Server.call(WS, 'setEnabled', {userId: selected.userId, enabled: true});
        if (res._Success) {
            Utils.toast.success(selected.username + ' enabled');
            await refresh();
        }
    });

    // ----------------------------------------------------------- password --

    $$('u-password').onclick(function () {
        if (!selected)
            return;
        document.getElementById('pw-who').textContent = selected.displayName || selected.username;
        $$('pw-value').clear();
        Utils.popup_open('u-pw-popup', 'pw-value');
    });

    $$('pw-cancel').onclick(function () {
        Utils.popup_close();
    });

    $$('pw-save').onclick(async function () {
        const pw = $$('pw-value').getValue() || '';
        if (pw.length < 8) {
            Utils.showMessage('Password too short', 'Passwords must be at least 8 characters.');
            return;
        }
        const res = await Server.call(WS, 'setPassword', {userId: selected.userId, password: pw});
        if (res._Success) {
            Utils.popup_close();
            Utils.toast.success('Password set for ' + selected.username);
        }
    });

    // ------------------------------------------------------------- delete --

    $$('u-delete').onclick(function () {
        if (!selected)
            return;
        //  Deletion is irreversible and the uid is retired permanently, so the
        //  confirmation says so rather than asking a generic "are you sure".
        Utils.yesNo('Delete user',
            'Permanently delete ' + selected.username + '? Their POSIX uid will never be '
            + 'reused, so files they own on managed computers stay orphaned rather than '
            + 'being inherited by someone else. Disabling is usually the better choice.',
            async function () {
                const res = await Server.call(WS, 'delete', {userId: selected.userId});
                if (res._Success) {
                    Utils.toast.success(selected.username + ' deleted');
                    await refresh();
                }
            });
    });

    await refresh();

})();
