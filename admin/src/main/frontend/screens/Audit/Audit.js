/* global $$, Server, AGGrid, DateTimeUtils */

'use strict';

(async function () {

    const WS = 'services/Audit';

    function when(ts) {
        if (!ts)
            return '';
        try {
            return DateTimeUtils.formatDate(ts);
        } catch (e) {
            return String(ts);
        }
    }

    //  Stored event types are constants; these are the words an administrator
    //  reads.  Anything not listed falls back to the raw type with underscores
    //  replaced, so a new event type is never invisible just because this map
    //  was not updated.
    const LABELS = {
        USER_CREATED:        'User created',
        USER_MODIFIED:       'User edited',
        USER_ENABLED:        'User enabled',
        USER_DISABLED:       'User disabled',
        USER_DELETED:        'User deleted',
        CREDENTIAL_RESET:    'Password set',
        GROUP_CREATED:       'Group created',
        GROUP_MODIFIED:      'Group edited',
        GROUP_DELETED:       'Group deleted',
        MEMBERSHIP_CHANGED:  'Membership changed',
        COMPUTER_ENROLLED:   'Computer joined',
        COMPUTER_ENABLED:    'Computer enabled',
        COMPUTER_DISABLED:   'Computer disabled',
        COMPUTER_LEFT:       'Computer left',
        ENROLL_CODE_CREATED: 'Enrollment code created',
        ENROLL_CODE_USED:    'Enrollment code used',
        ENROLL_FAILED:       'Enrollment refused',
        LOGIN_SUCCESS:       'Sign-in',
        LOGIN_FAILED:        'Sign-in failed',
        LOGIN_DENIED:        'Sign-in denied',
        CONSOLE_LOGIN:       'Console sign-in',
        CONSOLE_LOGIN_FAIL:  'Console sign-in failed',
        AGENT_ERROR:         'Agent error',
        SUDO_GRANTED:        'Sudo granted',
        SUDO_REVOKED:        'Sudo revoked'
    };

    function label(t) {
        return LABELS[t] || (t || '').replace(/_/g, ' ');
    }

    const columnDefs = [
        {headerName: 'When',   field: 'whenText', width: 175},
        {headerName: 'Event',  field: 'eventLabel', width: 190},
        {headerName: 'Who',    field: 'actorId', width: 150},
        {headerName: 'Target', field: 'targetId', width: 150},
        {headerName: 'Result', field: 'result', width: 100},
        {headerName: 'From',   field: 'sourceIp', width: 130},
        {headerName: 'Detail', field: 'detail', flex: 2}
    ];
    const grid = new AGGrid('a-grid', columnDefs, null);
    grid.show();

    //  Filters.  "(any)" is an explicit choice rather than a blank, so it is
    //  clear the list is unfiltered instead of looking like it failed to load.
    const types = await Server.call(WS, 'eventTypes');
    $$('a-type').clear();
    $$('a-type').add('', '(any event)');
    if (types._Success) {
        for (const t of (types.eventTypes || []))
            $$('a-type').add(t, label(t));
    }

    $$('a-result').clear();
    $$('a-result').add('', '(any result)');
    $$('a-result').add('SUCCESS', 'Success');
    $$('a-result').add('FAILURE', 'Failure');
    $$('a-result').add('DENIED',  'Denied');

    $$('a-window').clear();
    $$('a-window').add('24',  'Last 24 hours');
    $$('a-window').add('168', 'Last 7 days');
    $$('a-window').add('720', 'Last 30 days');
    $$('a-window').add('0',   'All time');
    $$('a-window').setValue('168');

    async function refresh() {
        const res = await Server.call(WS, 'search', {
            search:    $$('a-search').getValue(),
            eventType: $$('a-type').getValue(),
            result:    $$('a-result').getValue(),
            hours:     Number($$('a-window').getValue() || 0),
            max:       300
        });
        if (!res._Success)
            return;

        const rows = (res.events || []).map(function (e) {
            e.whenText = when(e.ts);
            e.eventLabel = label(e.eventType);
            return e;
        });
        grid.setRowData(rows);

        document.getElementById('a-count').textContent =
            rows.length + ' event' + (rows.length === 1 ? '' : 's')
            + (res.truncated ? ' (showing the most recent 300)' : '');
    }

    $$('a-refresh').onclick(refresh);
    $$('a-type').onChange(refresh);
    $$('a-result').onChange(refresh);
    $$('a-window').onChange(refresh);

    let searchTimer = null;
    $$('a-search').onChange(function () {
        if (searchTimer)
            clearTimeout(searchTimer);
        searchTimer = setTimeout(refresh, 250);
    });

    await refresh();

})();
