/* global $$, Utils, Server, AGGrid */

'use strict';

(async function () {

    const WS = 'services/ComputerGroups';
    let selected = null;
    let detailId = null;

    const columnDefs = [
        {headerName: 'Name',        field: 'name', width: 240},
        {headerName: 'Description', field: 'description', flex: 2},
        {headerName: 'Computers',   field: 'memberCount', width: 120}
    ];
    const grid = new AGGrid('cg-grid', columnDefs, 'computerGroupId');
    grid.show();

    function toolbarFor(row) {
        selected = row;
        $$('cg-open').enable(!!row);
        $$('cg-delete').enable(!!row);
    }

    //  The selection callback receives an array; the double-click callback
    //  receives nothing.  See screens/Users/Users.js.
    grid.setOnSelectionChanged(function (rows) {
        toolbarFor(rows && rows.length === 1 ? rows[0] : null);
    });
    grid.setOnRowDoubleClicked(function () {
        const row = grid.getSelectedRow();
        toolbarFor(row);
        if (row)
            openDetail(row.computerGroupId);
    });

    async function refresh() {
        const res = await Server.call(WS, 'list');
        if (!res._Success)
            return;
        const rows = res.computerGroups || [];
        grid.setRowData(rows);
        grid.clearSelection();
        toolbarFor(null);
        document.getElementById('cg-count').textContent =
            rows.length + (rows.length === 1 ? ' group' : ' groups');
    }

    $$('cg-new').onclick(function () {
        $$('ncg-name').clear();
        $$('ncg-description').clear();
        Utils.popup_open('cg-new-popup', 'ncg-name');
    });

    $$('ncg-cancel').onclick(function () { Utils.popup_close(); });

    $$('ncg-save').onclick(async function () {
        const name = ($$('ncg-name').getValue() || '').trim();
        if (!name) {
            Utils.showMessage('Required', 'Enter a name for the group.');
            return;
        }
        const res = await Server.call(WS, 'create', {
            name: name, description: $$('ncg-description').getValue()
        });
        if (res._Success) {
            Utils.popup_close();
            Utils.toast.success('Created ' + name);
            await refresh();
        }
    });

    async function openDetail(id) {
        const res = await Server.call(WS, 'get', {computerGroupId: id});
        if (!res._Success)
            return;
        const g = res.computerGroup;
        detailId = g.computerGroupId;

        document.getElementById('cgd-title').textContent = g.name;
        $$('cgd-name').setValue(g.name || '');
        $$('cgd-description').setValue(g.description || '');

        const box = document.getElementById('cgd-members');
        box.innerHTML = '';
        const computers = res.computers || [];
        if (computers.length === 0) {
            box.textContent = 'No computers have joined yet.';
        } else {
            for (const c of computers) {
                const label = document.createElement('label');
                const cb = document.createElement('input');
                cb.type = 'checkbox';
                cb.checked = !!c.member;
                //  defaultChecked is what the save path diffs against; without
                //  it, removing a computer reads as "no change".
                cb.defaultChecked = !!c.member;
                cb.setAttribute('data-computer-id', c.computerId);
                cb.style.marginRight = '8px';
                label.appendChild(cb);
                label.appendChild(document.createTextNode(
                    c.hostname + (c.displayName ? '  —  ' + c.displayName : '')));
                box.appendChild(label);
            }
        }
        Utils.popup_open('cg-detail-popup');
    }

    $$('cg-open').onclick(function () {
        if (selected)
            openDetail(selected.computerGroupId);
    });

    $$('cgd-close').onclick(function () { Utils.popup_close(); });

    $$('cgd-save').onclick(async function () {
        const res = await Server.call(WS, 'update', {
            computerGroupId: detailId,
            name: $$('cgd-name').getValue(),
            description: $$('cgd-description').getValue()
        });
        if (!res._Success)
            return;

        const boxes = document.getElementById('cgd-members').querySelectorAll('input[type=checkbox]');
        for (const cb of boxes) {
            if (cb.checked !== cb.defaultChecked) {
                await Server.call(WS, 'setMembership', {
                    computerGroupId: detailId,
                    computerId: Number(cb.getAttribute('data-computer-id')),
                    member: cb.checked
                });
            }
        }
        Utils.popup_close();
        Utils.toast.success('Saved');
        await refresh();
    });

    $$('cg-delete').onclick(function () {
        if (!selected)
            return;
        Utils.yesNo('Delete computer group',
            'Delete the computer group "' + selected.name + '"?',
            async function () {
                const res = await Server.call(WS, 'delete', {computerGroupId: selected.computerGroupId});
                if (res._Success) {
                    Utils.toast.success(selected.name + ' deleted');
                    await refresh();
                }
            });
    });

    await refresh();

})();
