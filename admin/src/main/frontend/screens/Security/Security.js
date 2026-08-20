/* global $$, Server, Utils */

'use strict';

(async function () {

    const WS = 'services/Mfa';

    function esc(s) {
        return String(s === null || s === undefined ? '' : s)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    }

    function show(id, on) {
        document.getElementById(id).style.display = on ? '' : 'none';
    }

    //  The secret arrives inside the otpauth URI, because that is how an
    //  authenticator receives it.  It is pulled back out for display because
    //  typing a key by hand is the path that works in every application, and
    //  this console has no way to draw a QR code without a library it is not
    //  allowed to fetch.
    function secretFromUri(uri) {
        const m = /[?&]secret=([A-Z2-7]+)/.exec(uri || '');
        return m ? m[1] : '';
    }

    function grouped(secret) {
        return (secret.match(/.{1,4}/g) || []).join(' ');
    }

    async function refresh() {
        const res = await Server.call(WS, 'status', {});
        if (!res._Success) {
            document.getElementById('sec-state').textContent =
                res._ErrorMessage || 'Could not read your sign-in settings.';
            return;
        }

        const req = res.requirement || 'OPTIONAL';
        let state;
        if (res.enrolled) {
            state = 'An authenticator is set up on this account. '
                  + res.recoveryCodesRemaining + ' recovery '
                  + (res.recoveryCodesRemaining === 1 ? 'code remains' : 'codes remain') + '.';
            if (res.recoveryCodesRemaining === 0) {
                state += '  You have none left -- generate new ones now, or losing your '
                       + 'phone will need an administrator.';
            }
        } else if (req === 'EVERYONE' || req === 'ADMINISTRATORS') {
            state = 'This organization requires a second factor. Set one up below.';
        } else {
            state = 'No authenticator is set up. Your password alone signs you in.';
        }
        document.getElementById('sec-state').textContent = state;

        show('sec-start',  !res.enrolled);
        show('sec-manage',  res.enrolled);
        show('sec-enroll',  false);
    }

    function showCodes(codes) {
        document.getElementById('sec-codes').innerHTML =
            (codes || []).map(function (c) { return esc(c); }).join('<br>');
        show('sec-codes-card', true);
    }

    $$('sec-begin').onclick(async function () {
        const res = await Server.call(WS, 'begin', {});
        if (!res.ok) {
            Utils.showMessage('Cannot start', res.message || 'Could not start enrollment.');
            return;
        }
        const secret = secretFromUri(res.provisioningUri);
        document.getElementById('sec-secret').textContent = grouped(secret);
        document.getElementById('sec-uri').textContent = res.provisioningUri;
        $$('sec-code').setValue('');
        document.getElementById('sec-enroll-msg').textContent = '';
        show('sec-start', false);
        show('sec-enroll', true);
    });

    $$('sec-confirm').onclick(async function () {
        const code = ($$('sec-code').getValue() || '').trim();
        if (!code) {
            document.getElementById('sec-enroll-msg').textContent = 'Enter the six digits.';
            return;
        }
        const res = await Server.call(WS, 'confirm', {code: code});
        if (!res.ok) {
            document.getElementById('sec-enroll-msg').textContent =
                res.message || 'That code is not correct.';
            return;
        }
        showCodes(res.recoveryCodes);
        await refresh();
    });

    $$('sec-newcodes').onclick(async function () {
        const yes = await Utils.yesNo('Replace recovery codes',
            'Your current recovery codes will stop working. Continue?');
        if (!yes)
            return;
        const res = await Server.call(WS, 'regenerateRecoveryCodes', {});
        if (!res.ok) {
            Utils.showMessage('Error', res.message || 'Could not generate new codes.');
            return;
        }
        showCodes(res.recoveryCodes);
        await refresh();
    });

    $$('sec-disable').onclick(async function () {
        const yes = await Utils.yesNo('Turn off the authenticator',
            'Your password alone will sign you in again. Continue?');
        if (!yes)
            return;
        const res = await Server.call(WS, 'disable', {});
        if (!res.ok) {
            Utils.showMessage('Error', 'Could not turn it off.');
            return;
        }
        show('sec-codes-card', false);
        await refresh();
    });

    $$('sec-codes-done').onclick(function () {
        show('sec-codes-card', false);
    });

    await refresh();

})();
