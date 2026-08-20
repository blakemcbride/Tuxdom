/* global Router, AppState */

'use strict';

/**
 * Application route table.
 *
 * This file is owned by the application — add a route here for each addressable
 * screen.  See kiss/Router.js for the route-definition format.  Routes are
 * registered at load; index.js calls Router.start() once components are ready.
 */

(function () {

    //  Device-aware page selection (mirrors the old screen-size logic in index.js).
    function loginPage() {
        return (screen.height * screen.width < 600000) ? 'mobile/login' : 'login';
    }
    function homePage() {
        //  Two front ends behind one address.  An administrator gets the
        //  console; everybody else gets their own portal -- their profile,
        //  their second factor, their SSH keys.
        //
        //  This is presentation only.  A person who edits the stored flag gets
        //  the console's menu and nothing else: every administrative service
        //  refuses them, because the server decides that independently (see
        //  com.tuxdom.auth.ServiceAccess).
        if (AppState.get('isAdmin') === false)
            return 'screens/Portal/Portal';
        return (screen.height * screen.width < 600000) ? 'mobile/page1' : 'screens/Framework/Framework';
    }

    //  Full-body screens
    Router.add('/login', { page: loginPage, auth: false });
    Router.add('/',      { page: homePage });

    //  Sub-screens loaded into the home shell's content region (shell defaults to '/').
    //  The navigation is deliberately small and uses ordinary business words --
    //  see the product plan section 11.  Add a screen here only when it earns a
    //  place in that list.
    Router.add('/dashboard', { page: 'screens/Dashboard/Dashboard', tag: 'app-screen-area' });
    Router.add('/users',     { page: 'screens/Users/Users',         tag: 'app-screen-area' });
    Router.add('/groups',    { page: 'screens/Groups/Groups',       tag: 'app-screen-area' });
    Router.add('/computers', { page: 'screens/Computers/Computers', tag: 'app-screen-area' });
    Router.add('/computer-groups', { page: 'screens/ComputerGroups/ComputerGroups', tag: 'app-screen-area' });
    Router.add('/access',    { page: 'screens/Access/Access',       tag: 'app-screen-area' });
    Router.add('/audit',     { page: 'screens/Audit/Audit',         tag: 'app-screen-area' });
    Router.add('/security',  { page: 'screens/Security/Security',   tag: 'app-screen-area' });
    Router.add('/shares',    { page: 'screens/Shares/Shares',       tag: 'app-screen-area' });
    Router.add('/backups',   { page: 'screens/Backups/Backups',     tag: 'app-screen-area' });
    Router.add('/settings',  { page: 'screens/Settings/Settings',   tag: 'app-screen-area' });

    //  File-based fallback: any URL that matches none of the routes above is loaded as a
    //  screen under 'screens', into the home shell's content region (the same place the
    //  routes above target).  So #/Reports/Daily loads screens/Reports/Daily without needing
    //  its own Router.add().  A ?tag= on the URL (or Router.go(path, tag)) overrides the region.
    Router.setScreenRoot('screens', { shell: '/', tag: 'app-screen-area' });

})();
