/* global $$, Utils, Server, Router */

'use strict';

(async function () {

    //  Navigation goes through the router so every screen has its own URL --
    //  deep-linkable, and Back/Forward navigate between screens rather than out
    //  of the application.
    const NAV = [
        ['nav-dashboard', '/dashboard'],
        ['nav-users',     '/users'],
        ['nav-groups',    '/groups'],
        ['nav-computers', '/computers'],
        ['nav-computer-groups', '/computer-groups'],
        ['nav-access',    '/access'],
        ['nav-shares',    '/shares'],
        ['nav-audit',     '/audit'],
        ['nav-security',  '/security'],
        ['nav-backups',   '/backups'],
        ['nav-settings',  '/settings']
    ];

    function markActive() {
        const current = Router.current() || '';
        for (const [id, path] of NAV) {
            const on = current === path || current.indexOf(path + '/') === 0;
            $$(id).element.classList.toggle('tux-active', on);
        }
    }

    for (const [id, path] of NAV) {
        $$(id).onclick(function () {
            Router.go(path);
            markActive();
        });
    }

    $$('nav-logout').onclick(function () {
        Utils.yesNo('Sign out', 'Sign out of the administration console?', function () {
            Server.logout();
        });
    });

    //  The organization name in the sidebar tells an administrator which
    //  installation they are looking at.  With more than one environment --
    //  and there usually is one -- that is the difference between editing
    //  production and editing a test server.
    const res = await Server.call('services/Dashboard', 'summary');
    if (res._Success && res.organization)
        document.getElementById('nav-org').textContent = res.organization;

    //  Land on the dashboard when the shell is opened directly.
    if (!Router.current() || Router.current() === '/')
        Router.go('/dashboard');

    markActive();
    window.addEventListener('hashchange', markActive);

})();
