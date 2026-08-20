/* global $$, Utils, Server, AGGrid */

'use strict';

(async function () {

    const WS = 'services/Groups';
    let selected = null;
    let detailGroupId = null;

    const columnDefs = [
        {headerName: 'Name',        field: 'name', width: 200},
        {headerName: 'Description', field: 'description', flex: 2},
        {headerName: 'Members',     field: 'memberCount', width: 110},
        {headerName: 'Status',      field: 'statusText', width: 110},
        {headerName: 'gid',         field: 'gid', width: 130}
    ];
    const grid = new AGGrid('g-grid', columnDefs, 'groupId');
    grid.show();

    function toolbarFor(row) {
        selected = row;
        $$('g-open').enable(!!row);
        $$('g-delete').enable(!!row);
    }

    //  See Users.js: the selection callback receives an array, and the
    //  double-click callback receives no arguments.
    grid.setOnSelectionChanged(function (selectedRows) {
        toolbarFor(selectedRows && selectedRows.length === 1 ? selectedRows[0] : null);
    });
    grid.setOnRowDoubleClicked(function () {
        const row = grid.getSelectedRow();
        toolbarFor(row);
        if (row)
            openDetail(row.groupId);
    });

    async function refresh() {
        const res = await Server.call(WS, 'list', {search: $$('g-search').getValue()});
        if (!res._Success)
            return;
        const rows = (res.groups || []).map(function (g) {
            g.statusText = g.enabled ? 'Active' : 'Archived';
            return g;
        });
        grid.setRowData(rows);
        grid.clearSelection();
        toolbarFor(null);
        document.getElementById('g-count').textContent =
            rows.length + (rows.length === 1 ? ' group' : ' groups');
    }

    let searchTimer = null;
    $$('g-search').onChange(function () {
        if (searchTimer)
            clearTimeout(searchTimer);
        searchTimer = setTimeout(refresh, 250);
    });

    // ---------------------------------------------------------------- new --

    $$('g-new').onclick(function () {
        $$('ng-name').clear();
        $$('ng-description').clear();
        Utils.popup_open('g-new-popup', 'ng-name');
    });

    $$('ng-cancel').onclick(function () {
        Utils.popup_close();
    });

    $$('ng-save').onclick(async function () {
        const name = ($$('ng-name').getValue() || '').trim();
        if (!name) {
            Utils.showMessage('Required', 'Enter a group name.');
            return;
        }
        const res = await Server.call(WS, 'create', {
            name: name,
            description: $$('ng-description').getValue()
        });
        if (res._Success) {
            Utils.popup_close();
            Utils.toast.success('Created ' + name);
            await refresh();
        }
    });

    // ------------------------------------------------------------- detail --

    async function openDetail(groupId) {
        const res = await Server.call(WS, 'get', {groupId: groupId});
        if (!res._Success)
            return;
        const g = res.group;
        detailGroupId = g.groupId;

        document.getElementById('gd-title').textContent = g.name;
        document.getElementById('gd-name').textContent = g.name;
        document.getElementById('gd-gid').textContent = g.gid;
        $$('gd-description').setValue(g.description || '');
        $$('gd-enabled').setValue(!!g.enabled);

        //  Members and non-members arrive together and are shown as one checked
        //  list, so adding and removing are the same gesture rather than two
        //  different controls doing opposite things.
        const box = document.getElementById('gd-members');
        box.innerHTML = '';

        const entries = [];
        for (const m of (res.members || []))
            entries.push({userId: m.userId, username: m.username, displayName: m.displayName, member: true});
        for (const a of (res.available || []))
            entries.push({userId: a.userId, username: a.username, displayName: a.displayName, member: false});
        entries.sort(function (x, y) {
            return x.username < y.username ? -1 : (x.username > y.username ? 1 : 0);
        });

        if (entries.length === 0) {
            box.textContent = 'No users exist yet.';
        } else {
            for (const e of entries) {
                const label = document.createElement('label');
                const cb = document.createElement('input');
                cb.type = 'checkbox';
                cb.checked = e.member;
                cb.defaultChecked = e.member;
                cb.setAttribute('data-user-id', e.userId);
                cb.style.marginRight = '8px';
                label.appendChild(cb);
                label.appendChild(document.createTextNode(
                    e.username + (e.displayName ? '  —  ' + e.displayName : '')));
                box.appendChild(label);
            }
        }

        Utils.popup_open('g-detail-popup');
    }

    $$('g-open').onclick(function () {
        if (selected)
            openDetail(selected.groupId);
    });

    $$('gd-close').onclick(function () {
        Utils.popup_close();
    });

    $$('gd-save').onclick(async function () {
        const res = await Server.call(WS, 'update', {
            groupId: detailGroupId,
            description: $$('gd-description').getValue(),
            enabled: $$('gd-enabled').getValue()
        });
        if (!res._Success)
            return;

        //  One call per membership change, so each lands in the audit trail as
        //  its own event naming the person and the group.
        const boxes = document.getElementById('gd-members').querySelectorAll('input[type=checkbox]');
        for (const cb of boxes) {
            if (cb.checked !== cb.defaultChecked) {
                await Server.call(WS, 'setMembership', {
                    userId: Number(cb.getAttribute('data-user-id')),
                    groupId: detailGroupId,
                    member: cb.checked
                });
            }
        }

        Utils.popup_close();
        Utils.toast.success('Saved');
        await refresh();
    });

    // ------------------------------------------------------------- delete --

    $$('g-delete').onclick(function () {
        if (!selected)
            return;
        Utils.yesNo('Delete group',
            'Delete the group "' + selected.name + '"?',
            async function () {
                const res = await Server.call(WS, 'delete', {groupId: selected.groupId});
                if (res._Success) {
                    Utils.toast.success(selected.name + ' deleted');
                    await refresh();
                }
            });
    });

    await refresh();

})();
