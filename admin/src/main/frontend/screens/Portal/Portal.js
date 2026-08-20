/* global $$, Utils, Server, Router, DateTimeUtils */

'use strict';

(async function () {

    //  Four sections in one full-body screen rather than four routed
    //  sub-screens.  An employee visits this page a handful of times a year --
    //  when they get a laptop, when they lose one, when their password expires
    //  -- and everything they came for should be visible by scrolling, not
    //  discoverable by navigating.
    const SECTIONS = [
        ['portal-nav-account', 'portal-account'],
        ['portal-nav-signin',  'portal-signin'],
        ['portal-nav-keys',    'portal-keys'],
        ['portal-nav-shares',  'portal-shares'],
        ['portal-nav-apps',    'portal-apps']
    ];

    function show(sectionId) {
        for (const [navId, secId] of SECTIONS) {
            const on = secId === sectionId;
            //  Defensive on purpose.  A section named here but missing from the
            //  HTML used to throw inside this loop, which ran before everything
            //  else on the screen -- so one absent element left the whole portal
            //  blank, with no error visible to the person looking at it.  One
            //  missing piece should cost that piece, not the page.
            const el = document.getElementById(secId);
            if (el)
                el.style.display = on ? '' : 'none';
            const nav = $$(navId);
            if (nav && nav.element)
                nav.element.classList.toggle('tux-active', on);
        }
    }

    //  Guarded for the same reason show() is, and this is where it actually
    //  bit: a nav button named here but absent from the HTML made $$() return
    //  undefined, the .onclick threw, and the whole screen died at its first
    //  statement -- leaving a portal that rendered its static HTML and did
    //  nothing, with every symptom pointing at the services instead.
    for (const [navId, secId] of SECTIONS) {
        const b = $$(navId);
        if (b && b.onclick)
            b.onclick(function () { show(secId); });
    }

    $$('portal-nav-logout').onclick(function () {
        Utils.yesNo('Sign out', 'Sign out?', function () {
            Server.logout();
        });
    });

    //  Everything the browser prints comes from the server, and some of it --
    //  a key's name, a browser's user-agent -- is text somebody else chose.
    //  Escaped on the way in, once, so no caller has to remember.
    function esc(s) {
        return String(s === null || s === undefined ? '' : s)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function when(ms) {
        return !ms ? 'never' : DateTimeUtils.formatDate(ms);
    }

    function setHtml(id, html) {
        document.getElementById(id).innerHTML = html;
    }

    function setText(id, text) {
        document.getElementById(id).textContent = text;
    }

    /* ---------------------------------------------------------------- */
    /*  Your account                                                     */
    /* ---------------------------------------------------------------- */

    let minLength = 12;

    async function loadMe() {
        const r = await Server.call('services/Profile', 'me');
        if (!r._Success)
            return;
        setText('pa-display',  r.displayName || '');
        setText('pa-username', r.username || '');
        setText('pa-groups',   (r.groups && r.groups.length) ? r.groups.join(', ') : 'none');
        setText('pa-last',     when(r.lastAuth));
        if (r.passwordMinLength)
            minLength = r.passwordMinLength;
        setText('portal-org', r.organization || '');
    }

    $$('pw-save').onclick(async function () {
        const cur = $$('pw-current').getValue();
        const next = $$('pw-new').getValue();
        const again = $$('pw-again').getValue();
        if (!cur || !next) {
            Utils.showMessage('Change password', 'Fill in your current and new password.');
            return;
        }
        //  Checked here as well as on the server.  The server is the authority
        //  and rejects a mismatch anyway; catching it in the browser means the
        //  person is told before their current password is sent anywhere.
        if (next !== again) {
            Utils.showMessage('Change password', 'The two new passwords do not match.');
            $$('pw-again').clear().focus();
            return;
        }
        if (next.length < minLength) {
            Utils.showMessage('Change password',
                'Your new password must be at least ' + minLength + ' characters.');
            return;
        }
        const r = await Server.call('services/Profile', 'changePassword',
                                    { currentPassword: cur, newPassword: next });
        if (r._Success && r.ok !== false) {
            $$('pw-current').clear();
            $$('pw-new').clear();
            $$('pw-again').clear();
            //  Said plainly, because the consequence is not obvious: this is the
            //  password for their computers too, and they will meet it at the
            //  next screen lock.
            Utils.showMessage('Change password',
                'Your password is changed.  Use it the next time you log in to your computer.');
        } else {
            Utils.showMessage('Change password', r.message || 'That password was not accepted.');
        }
    });

    /* ---------------------------------------------------------------- */
    /*  Sign-in security                                                 */
    /* ---------------------------------------------------------------- */

    async function loadMfa() {
        const r = await Server.call('services/Mfa', 'status');
        if (!r._Success)
            return;
        if (r.enrolled) {
            setText('mfa-state',
                'An authenticator app is set up on your account.'
                + (r.recoveryCodesRemaining !== undefined
                   ? '  You have ' + r.recoveryCodesRemaining + ' recovery code(s) left.' : ''));
            $$('mfa-enroll').element.style.display = 'none';
        } else if (r.required) {
            //  The server answers for this person, so a requirement that
            //  reaches them through a group they are in reads the same as one
            //  that applies to everybody -- which, to them, it does.
            setText('mfa-state', r.requiredByGroup
                ? 'A second factor is required for your group.  Set one up below.'
                : 'Your organization requires a second factor.  Set one up below.');
            $$('mfa-enroll').element.style.display = '';
        } else {
            setText('mfa-state', 'You have no second factor.  Setting one up is recommended.');
            $$('mfa-enroll').element.style.display = '';
        }
    }

    $$('mfa-enroll').onclick(async function () {
        const r = await Server.call('services/Mfa', 'begin');
        if (!r._Success || r.ok === false) {
            Utils.showMessage('Authenticator', r.message || 'Could not start enrollment.');
            return;
        }
        //  The provisioning URI carries the shared secret.  Shown as text
        //  because there is no QR encoder in the page and a wrong-looking QR
        //  code is worse than an honest string somebody can paste.
        setText('mfa-secret', r.provisioningUri || '');
        document.getElementById('mfa-enrolling').style.display = '';
        $$('mfa-code').clear().focus();
    });

    $$('mfa-cancel').onclick(function () {
        document.getElementById('mfa-enrolling').style.display = 'none';
    });

    $$('mfa-confirm').onclick(async function () {
        const code = $$('mfa-code').getValue();
        if (!code) {
            $$('mfa-code').focus();
            return;
        }
        const r = await Server.call('services/Mfa', 'confirm', { code: code });
        if (!r._Success || r.ok === false) {
            Utils.showMessage('Authenticator', r.message || 'That code is not correct.');
            $$('mfa-code').clear().focus();
            return;
        }
        document.getElementById('mfa-enrolling').style.display = 'none';
        //  Into the page, not into a dialog.  Utils.showMessage sets its body
        //  with textContent, so any markup passed to it is printed literally --
        //  which would have turned the one and only display of somebody's
        //  recovery codes into a wall of visible <br> tags.
        setText('mfa-recovery-codes', (r.recoveryCodes || []).join('\n'));
        document.getElementById('mfa-recovery').style.display = '';
        await loadMfa();
    });

    async function loadSessions() {
        const r = await Server.call('services/Profile', 'sessions');
        if (!r._Success)
            return;
        const rows = (r.sessions || []).map(function (s) {
            return '<div class="portal-row">'
                 + '<div class="portal-row-main">' + esc(s.browser || 'unknown browser')
                 + (s.current ? ' <span class="portal-tag">this one</span>' : '') + '</div>'
                 + '<div class="portal-row-sub">from ' + esc(s.from) + ', last used ' + esc(when(s.lastSeen)) + '</div>'
                 + (s.current ? '' : '<button class="portal-link" data-session="' + esc(s.id) + '">Sign out</button>')
                 + '</div>';
        });
        setHtml('sessions-list', rows.length ? rows.join('') : '<p class="portal-note">No other sessions.</p>');
        for (const b of document.querySelectorAll('#sessions-list [data-session]')) {
            b.onclick = async function () {
                const r2 = await Server.call('services/Profile', 'revokeSession',
                                             { id: this.getAttribute('data-session') });
                if (r2._Success && r2.ok !== false)
                    await loadSessions();
                else
                    Utils.showMessage('Sessions', (r2 && r2.message) || 'Could not sign that session out.');
            };
        }
    }

    async function loadHistory() {
        const r = await Server.call('services/Profile', 'loginHistory', { limit: 15 });
        if (!r._Success)
            return;
        const rows = (r.events || []).map(function (e) {
            return '<div class="portal-row">'
                 + '<div class="portal-row-main">' + esc(e.what) + '</div>'
                 + '<div class="portal-row-sub">' + esc(when(e.when))
                 + (e.from ? ', from ' + esc(e.from) : '') + '</div>'
                 + '</div>';
        });
        setHtml('history-list', rows.length ? rows.join('') : '<p class="portal-note">Nothing yet.</p>');
    }

    /* ---------------------------------------------------------------- */
    /*  Passkeys                                                         */
    /* ---------------------------------------------------------------- */

    //  The browser's WebAuthn API speaks ArrayBuffers; the server speaks
    //  base64url.  These two functions are the whole translation layer, kept
    //  together so the encoding can be reasoned about in one place.
    function b64urlToBytes(s) {
        const pad = s.replace(/-/g, '+').replace(/_/g, '/');
        const bin = atob(pad + '='.repeat((4 - pad.length % 4) % 4));
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++)
            out[i] = bin.charCodeAt(i);
        return out;
    }

    function bytesToB64url(buf) {
        const b = new Uint8Array(buf);
        let s = '';
        for (let i = 0; i < b.length; i++)
            s += String.fromCharCode(b[i]);
        return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    const passkeysSupported = !!(window.PublicKeyCredential && navigator.credentials);

    async function loadPasskeys() {
        if (!passkeysSupported) {
            document.getElementById('passkey-unsupported').style.display = '';
            $$('passkey-add').element.style.display = 'none';
        }
        const r = await Server.call('services/Passkeys', 'mine');
        if (!r._Success)
            return;
        const list = r.passkeys || [];
        setHtml('passkeys-list', list.length
            ? list.map(function (k) {
                return '<div class="portal-row">'
                     + '<div class="portal-row-main">' + esc(k.label) + '</div>'
                     + '<div class="portal-row-sub">added ' + esc(when(k.created))
                     + ', last used ' + esc(when(k.lastUsed)) + '</div>'
                     + '<button class="portal-link" data-passkey="' + esc(k.passkeyId) + '">Remove</button>'
                     + '</div>';
              }).join('')
            : '<p class="portal-note">You have no passkeys yet.</p>');
        for (const b of document.querySelectorAll('#passkeys-list [data-passkey]')) {
            b.onclick = function () {
                const id = this.getAttribute('data-passkey');
                Utils.yesNo('Remove passkey', 'Remove this passkey?  You will not be able to'
                                            + ' sign in with it again.', async function () {
                    const r2 = await Server.call('services/Passkeys', 'remove', { passkeyId: Number(id) });
                    if (r2._Success && r2.ok !== false)
                        await loadPasskeys();
                    else
                        Utils.showMessage('Passkeys', (r2 && r2.message) || 'Could not remove it.');
                });
            };
        }
    }

    $$('passkey-add').onclick(async function () {
        if (!passkeysSupported) {
            Utils.showMessage('Passkeys', 'This browser cannot use passkeys.');
            return;
        }
        const begin = await Server.call('services/Passkeys', 'beginRegister');
        if (!begin._Success || begin.ok === false) {
            Utils.showMessage('Passkeys', begin.message || 'Could not start.');
            return;
        }
        let cred;
        try {
            cred = await navigator.credentials.create({
                publicKey: {
                    challenge: b64urlToBytes(begin.challenge),
                    rp: { id: begin.rpId, name: begin.rpName },
                    user: {
                        id: b64urlToBytes(begin.userId),
                        name: begin.userName,
                        displayName: begin.userDisplayName
                    },
                    //  ES256 first, then RS256: the two the server verifies.
                    pubKeyCredParams: [{ type: 'public-key', alg: -7 },
                                       { type: 'public-key', alg: -257 }],
                    //  residentKey 'required' is what makes this a PASSKEY
                    //  rather than a second factor.  A discoverable credential
                    //  is stored on the authenticator with the account it
                    //  belongs to, so signing in needs no username first -- the
                    //  authenticator offers the account itself.  Without it the
                    //  credential can only be used when the server already says
                    //  which credential to look for, and the sign-in page would
                    //  have to ask who you are before it could help you, which
                    //  also tells anybody who asks which usernames exist.
                    //
                    //  userVerification confirms a person is there.  The server
                    //  insists on the flag regardless; asking makes the
                    //  authenticator prompt rather than silently decline.
                    authenticatorSelection: {
                        residentKey: 'required',
                        requireResidentKey: true,
                        userVerification: 'preferred'
                    },
                    excludeCredentials: (begin.excludeCredentials || []).map(function (id) {
                        return { type: 'public-key', id: b64urlToBytes(id) };
                    }),
                    timeout: 120000
                }
            });
        } catch (e) {
            //  A cancelled prompt is the common case and is not an error worth
            //  a dialog that looks like a failure.
            if (e && (e.name === 'NotAllowedError' || e.name === 'AbortError'))
                return;
            Utils.showMessage('Passkeys', 'That did not work: ' + (e && e.message ? e.message : e));
            return;
        }
        if (!cred)
            return;
        const r = await Server.call('services/Passkeys', 'finishRegister', {
            challenge: begin.challenge,
            label: 'Passkey',
            clientDataJSON: bytesToB64url(cred.response.clientDataJSON),
            attestationObject: bytesToB64url(cred.response.attestationObject)
        });
        if (r._Success && r.ok !== false)
            await loadPasskeys();
        else
            Utils.showMessage('Passkeys', r.message || 'That passkey was not accepted.');
    });

    /* ---------------------------------------------------------------- */
    /*  SSH keys                                                         */
    /* ---------------------------------------------------------------- */

    async function loadKeys() {
        const r = await Server.call('services/SshKeys', 'mine');
        if (!r._Success)
            return;
        const keys = r.keys || [];
        let html = '';
        //  An employee whose SSH access is switched off can register keys all
        //  day and none of them will work.  Saying so here is the difference
        //  between a puzzling afternoon and one sentence to their administrator.
        if (!r.sshEnabled)
            html += '<p class="portal-warn">SSH access is switched off for your account, so'
                  + ' these keys will not work until an administrator turns it on.</p>';
        html += keys.length
            ? keys.map(function (k) {
                return '<div class="portal-row">'
                     + '<div class="portal-row-main">' + esc(k.label) + ' <span class="portal-tag">' + esc(k.type) + '</span></div>'
                     + '<div class="portal-row-sub">' + esc(k.fingerprint) + ', added ' + esc(when(k.created)) + '</div>'
                     + '<button class="portal-link" data-key="' + esc(k.keyId) + '">Remove</button>'
                     + '</div>';
              }).join('')
            : '<p class="portal-note">You have no keys registered.</p>';
        setHtml('keys-list', html);
        for (const b of document.querySelectorAll('#keys-list [data-key]')) {
            b.onclick = function () {
                const id = this.getAttribute('data-key');
                Utils.yesNo('Remove key', 'Remove this key?  It will stop working on every'
                                        + ' server within a few minutes.', async function () {
                    const r2 = await Server.call('services/SshKeys', 'remove', { keyId: Number(id) });
                    if (r2._Success && r2.ok !== false)
                        await loadKeys();
                    else
                        Utils.showMessage('SSH keys', (r2 && r2.message) || 'Could not remove that key.');
                });
            };
        }
    }

    $$('key-add').onclick(async function () {
        const label = $$('key-label').getValue();
        const text = $$('key-text').getValue();
        if (!text) {
            $$('key-text').focus();
            return;
        }
        const r = await Server.call('services/SshKeys', 'add', { label: label, key: text });
        if (r._Success && r.ok !== false) {
            $$('key-label').clear();
            $$('key-text').clear();
            await loadKeys();
        } else {
            //  The server's message is written for whoever pasted the key and
            //  says what is wrong with it, so it is shown unchanged.
            Utils.showMessage('Add key', r.message || 'That key was not accepted.');
        }
    });

    /* ---------------------------------------------------------------- */
    /*  Shared directories                                               */
    /* ---------------------------------------------------------------- */

    async function loadShares() {
        const r = await Server.call('services/FileShares', 'mine');
        if (!r._Success)
            return;
        const list = r.shares || [];
        setHtml('shares-list', list.length
            ? list.map(function (s) {
                const where = (s.availableAt || []).map(function (w) {
                    return esc(w.computer) + ': ' + esc(w.at);
                }).join('<br>');
                return '<div class="portal-row">'
                     + '<div class="portal-row-main">' + esc(s.name) + '</div>'
                     + '<div class="portal-row-sub">shared by ' + esc(s.offeredBy) + '</div>'
                     + '<div class="portal-row-sub">' + (where || 'not set up on any computer yet') + '</div>'
                     + '</div>';
              }).join('')
            : '<p class="portal-note">No folders have been shared with you.</p>');
    }

    /* ---------------------------------------------------------------- */
    /*  Applications                                                     */
    /* ---------------------------------------------------------------- */

    async function loadApps() {
        const r = await Server.call('services/Applications', 'launcher');
        if (!r._Success)
            return;
        const apps = r.applications || [];
        setHtml('apps-list', apps.length
            ? apps.map(function (a) {
                const name = a.url
                    ? '<a href="' + esc(a.url) + '">' + esc(a.name) + '</a>'
                    : esc(a.name);
                return '<div class="portal-row">'
                     + '<div class="portal-row-main">' + name + '</div>'
                     + (a.description ? '<div class="portal-row-sub">' + esc(a.description) + '</div>' : '')
                     + '</div>';
              }).join('')
            : '<p class="portal-note">No applications have been shared with you.</p>');
    }

    /* ---------------------------------------------------------------- */

    show('portal-account');
    await loadMe();
    await loadMfa();
    await loadSessions();
    await loadHistory();
    await loadKeys();
    await loadPasskeys();
    await loadShares();
    await loadApps();

})();
