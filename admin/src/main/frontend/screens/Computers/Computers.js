/* global $$, Utils, Server, AGGrid, DateTimeUtils */

'use strict';

(async function () {

    const WS = 'services/Computers';
    let selected = null;
    let detailComputerId = null;
    let pollTimer = null;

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
        {headerName: 'Hostname',         field: 'hostname', width: 190},
        {headerName: 'State',            field: 'health', width: 150},
        {headerName: 'Description',      field: 'displayName', flex: 1},
        {headerName: 'Operating system', field: 'osText', width: 180},
        {headerName: 'Agent',            field: 'agentVersion', width: 90},
        {headerName: 'Last check-in',    field: 'lastCheckinText', width: 175},
        {headerName: 'Offline cache',    field: 'cachedText', width: 130},
        {headerName: 'Address',          field: 'lastIp', width: 140}
    ];
    const grid = new AGGrid('c-grid', columnDefs, 'computerId');
    grid.show();

    function toolbarFor(row) {
        selected = row;
        const has = !!row;
        $$('c-open').enable(has);
        $$('c-remove').enable(has);
        $$('c-disable').enable(has && row.enabled);
        $$('c-enable').enable(has && !row.enabled);
    }

    //  The selection callback is handed an array; the double-click callback is
    //  handed nothing.  See screens/Users/Users.js.
    grid.setOnSelectionChanged(function (selectedRows) {
        toolbarFor(selectedRows && selectedRows.length === 1 ? selectedRows[0] : null);
    });
    grid.setOnRowDoubleClicked(function () {
        const row = grid.getSelectedRow();
        toolbarFor(row);
        if (row)
            openDetail(row.computerId);
    });

    function decorate(c) {
        c.osText = [c.osName, c.osVersion].filter(Boolean).join(' ');
        c.lastCheckinText = when(c.lastCheckin);
        c.cachedText = c.hasCachedCredentials ? 'Holds credentials' : '';
        return c;
    }

    async function refresh(preserveSelection) {
        const keep = preserveSelection && selected ? selected.computerId : null;
        const res = await Server.call(WS, 'list', {search: $$('c-search').getValue()});
        if (!res._Success)
            return;
        const rows = (res.computers || []).map(decorate);
        grid.setRowData(rows);
        grid.clearSelection();
        toolbarFor(null);
        if (keep) {
            const again = rows.filter(function (r) { return r.computerId === keep; });
            if (again.length === 1)
                toolbarFor(again[0]);
        }
        document.getElementById('c-count').textContent =
            rows.length + (rows.length === 1 ? ' computer' : ' computers');
    }

    let searchTimer = null;
    $$('c-search').onChange(function () {
        if (searchTimer)
            clearTimeout(searchTimer);
        searchTimer = setTimeout(function () { refresh(true); }, 250);
    });

    // ---------------------------------------------------------- enrollment --

    $$('c-add').onclick(async function () {
        const res = await Server.call(WS, 'createEnrollmentCode', {note: 'console'});
        if (!res._Success)
            return;
        //  Shown once and never again -- only the hash is stored.
        document.getElementById('cc-code').textContent = res.code;
        document.getElementById('cc-server').textContent = window.location.hostname;
        document.getElementById('cc-expires').textContent =
            'This code can be used once, and expires in ' + res.expiresInMinutes + ' minutes.';
        Utils.popup_open('c-code-popup');

        //  While the dialog is open, keep refreshing so the computer shows up on
        //  its own the moment it joins.  That is the Phase 2 promise -- join with
        //  one command and it appears -- and watching it happen is how an
        //  administrator knows the join worked without walking back to the machine.
        if (pollTimer)
            clearInterval(pollTimer);
        pollTimer = setInterval(function () { refresh(true); }, 3000);
    });

    $$('cc-close').onclick(async function () {
        if (pollTimer) {
            clearInterval(pollTimer);
            pollTimer = null;
        }
        Utils.popup_close();
        await refresh(false);
    });

    // ------------------------------------------------------- pending codes --

    async function renderPendingCodes() {
        const res = await Server.call(WS, 'listEnrollmentCodes');
        const box = document.getElementById('pc-list');
        box.innerHTML = '';
        if (!res._Success)
            return;
        const codes = res.codes || [];
        if (codes.length === 0) {
            box.textContent = 'No enrollment codes are waiting to be used.';
            box.className = 'tux-muted';
            return;
        }
        box.className = '';
        for (const c of codes) {
            const row = document.createElement('div');
            row.className = 'tux-detail-row';

            const k = document.createElement('div');
            k.className = 'tux-detail-k';
            k.textContent = 'expires ' + when(c.expires);

            const v = document.createElement('div');
            v.style.flex = '1';
            v.textContent = 'issued by ' + (c.createdBy || 'unknown')
                          + (c.note ? ' (' + c.note + ')' : '');

            const btn = document.createElement('button');
            btn.textContent = 'Cancel';
            btn.onclick = async function () {
                const r = await Server.call(WS, 'revokeEnrollmentCode', {codeId: c.codeId});
                if (r._Success) {
                    Utils.toast.success('Code cancelled');
                    await renderPendingCodes();
                }
            };

            row.appendChild(k);
            row.appendChild(v);
            row.appendChild(btn);
            box.appendChild(row);
        }
    }

    $$('c-codes').onclick(async function () {
        await renderPendingCodes();
        Utils.popup_open('c-codes-popup');
    });

    $$('pc-close').onclick(function () {
        Utils.popup_close();
    });

    // ------------------------------------------------------------- detail --

    async function openDetail(computerId) {
        const res = await Server.call(WS, 'get', {computerId: computerId});
        if (!res._Success)
            return;
        const c = decorate(res.computer);
        detailComputerId = c.computerId;

        function set(id, value) {
            document.getElementById(id).textContent =
                (value === null || value === undefined || value === '') ? '—' : String(value);
        }

        document.getElementById('cd-title').textContent = c.displayName || c.hostname;
        set('cd-hostname',  c.hostname);
        set('cd-os',        c.osText);
        set('cd-kernel',    c.kernelVersion);
        set('cd-agent',     c.agentVersion);
        set('cd-enrolled',  when(c.enrolled));
        set('cd-checkin',   when(c.lastCheckin));
        set('cd-ip',        c.lastIp);
        set('cd-machineid', c.machineId);

        const health = document.getElementById('cd-health');
        health.textContent = c.health;
        health.className = (c.health === 'Online') ? 'tux-ok'
                         : (c.health === 'Disabled' || c.health === 'Not seen recently') ? 'tux-bad'
                         : 'tux-warn';

        //  Say whether the machine is on the current policy, not just which
        //  number it has -- "184" means nothing without the comparison.
        const applied = c.policyVersionApplied;
        document.getElementById('cd-policy').textContent =
            (applied === null || applied === undefined) ? 'none yet'
            : (applied >= res.policyVersion
                ? applied + ' (current)'
                : applied + ' of ' + res.policyVersion + ' — update pending');

        //  Cached credentials are a security-relevant fact about a machine that
        //  might be lost or stolen, so it is stated rather than left as a flag.
        document.getElementById('cd-cached').textContent = c.hasCachedCredentials
            ? 'Yes — users who signed in here can still sign in offline'
            : 'No';

        $$('cd-display').setValue(c.displayName || '');

        //  The "who can use this computer" half of the question this page
        //  exists to answer.
        const accessBox = document.getElementById('cd-access');
        accessBox.textContent = 'Checking...';
        const acc = await Server.call('services/Access', 'forComputer', {computerId: c.computerId});
        accessBox.innerHTML = '';
        if (acc._Success) {
            const users = acc.users || [];
            if (users.length === 0) {
                //  Default-deny: no rule means nobody, which reads as a bug
                //  unless it is stated.
                const d = document.createElement('div');
                d.className = 'tux-attention';
                d.textContent = 'Nobody can sign in to this computer. No access rule covers it.';
                accessBox.appendChild(d);
            } else {
                for (const u of users) {
                    const chip = document.createElement('span');
                    chip.className = 'tux-chip';
                    chip.textContent = u.username + (u.canSudo ? ' (sudo)' : '')
                                     + (u.enabled ? '' : ' — disabled');
                    accessBox.appendChild(chip);
                }
            }
        } else {
            accessBox.textContent = 'Could not determine access.';
        }

        const act = document.getElementById('cd-activity');
        act.innerHTML = '';
        const activity = res.activity || [];
        if (activity.length === 0) {
            act.textContent = 'Nothing recorded for this computer yet.';
        } else {
            for (const a of activity) {
                const d = document.createElement('div');
                d.textContent = when(a.ts) + '  —  ' + a.eventType
                              + (a.result === 'SUCCESS' ? '' : ' (' + a.result + ')')
                              + (a.actorId ? '  ' + a.actorId : '')
                              + (a.detail ? '  ' + a.detail : '');
                act.appendChild(d);
            }
        }

        Utils.popup_open('c-detail-popup');
    }

    $$('c-open').onclick(function () {
        if (selected)
            openDetail(selected.computerId);
    });

    $$('cd-close').onclick(function () {
        Utils.popup_close();
    });

    $$('cd-save').onclick(async function () {
        const res = await Server.call(WS, 'update', {
            computerId: detailComputerId,
            displayName: $$('cd-display').getValue()
        });
        if (res._Success) {
            Utils.popup_close();
            Utils.toast.success('Saved');
            await refresh(true);
        }
    });

    // ------------------------------------------------- disable / enable ----

    $$('c-disable').onclick(function () {
        if (!selected)
            return;
        Utils.yesNo('Disable computer',
            'Disable ' + selected.hostname + '? Its credential is revoked immediately, so it '
            + 'can no longer authenticate anyone centrally. Local accounts on that machine '
            + 'are unaffected. Re-enabling will require joining it again.',
            async function () {
                const res = await Server.call(WS, 'setEnabled',
                                              {computerId: selected.computerId, enabled: false});
                if (res._Success) {
                    Utils.toast.success(selected.hostname + ' disabled');
                    await refresh(false);
                }
            });
    });

    $$('c-enable').onclick(async function () {
        if (!selected)
            return;
        const hostname = selected.hostname;
        const res = await Server.call(WS, 'setEnabled', {computerId: selected.computerId, enabled: true});
        if (!res._Success)
            return;
        await refresh(false);
        //  Re-enabling restores the record but not the revoked credential.  Say
        //  so plainly rather than letting an administrator believe the machine
        //  is working again and discover otherwise when someone cannot log in.
        if (res.requiresReEnrollment) {
            Utils.showMessage('Re-enrollment required',
                hostname + ' is enabled again, but the credential revoked when it was disabled '
                + 'has not come back. Run "sudo tuxdom join" on that computer with a new '
                + 'enrollment code.');
        }
    });

    // ------------------------------------------------------------- remove --

    $$('c-remove').onclick(function () {
        if (!selected)
            return;
        Utils.yesNo('Remove computer',
            'Remove ' + selected.hostname + ' from the organization entirely? Use this for a '
            + 'machine that is gone. If the computer still exists, run "tuxdom leave" '
            + 'on it instead — removing it here leaves it configured for an organization it '
            + 'is no longer part of. Its audit history is kept.',
            async function () {
                const res = await Server.call(WS, 'remove', {computerId: selected.computerId});
                if (res._Success) {
                    Utils.toast.success(selected.hostname + ' removed');
                    await refresh(false);
                }
            });
    });

    await refresh(false);

})();
