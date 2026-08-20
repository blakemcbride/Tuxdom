/* global $$, Utils, Server */

'use strict';

(async function () {

    const WS = 'services/Access';
    let data = null;

    //  Subject and target values are encoded as "TYPE:id" in one drop-down each,
    //  rather than a type selector plus a second list that has to be repopulated.
    //  One control per clause keeps the row reading as a sentence.
    function subjectValue(type, id) { return type + ':' + (id === undefined || id === null ? '' : id); }

    function parsePair(v) {
        const i = String(v || '').indexOf(':');
        if (i < 0)
            return null;
        const type = v.substring(0, i);
        const rest = v.substring(i + 1);
        return {type: type, id: rest === '' ? null : Number(rest)};
    }

    function fillChoosers() {
        $$('r-subject').clear();
        $$('r-subject').add(subjectValue('ALL_USERS'), 'Everyone');
        for (const g of (data.groups || []))
            $$('r-subject').add(subjectValue('GROUP', g.groupId), 'Group: ' + g.name);
        for (const u of (data.users || []))
            $$('r-subject').add(subjectValue('USER', u.userId), 'Person: ' + u.username);

        $$('r-permission').clear();
        $$('r-permission').add('LOGIN', 'may sign in to');
        $$('r-permission').add('DENY',  'may NOT sign in to');
        $$('r-permission').add('SUDO',  'may use sudo on');
        //  Section 9.1: SSH is its own permission, so an administrator can grant
        //  server access without granting desktop login, and withdraw it without
        //  touching either.
        $$('r-permission').add('SSH',   'may SSH to');

        $$('r-target').clear();
        $$('r-target').add(subjectValue('ALL_COMPUTERS'), 'all computers');
        for (const g of (data.computerGroups || []))
            $$('r-target').add(subjectValue('COMPUTER_GROUP', g.computerGroupId), 'Group: ' + g.name);
        for (const c of (data.computers || []))
            $$('r-target').add(subjectValue('COMPUTER', c.computerId), 'Computer: ' + c.hostname);

        $$('x-user').clear();
        for (const u of (data.users || []))
            $$('x-user').add(String(u.userId), u.username);
        $$('x-computer').clear();
        for (const c of (data.computers || []))
            $$('x-computer').add(String(c.computerId), c.hostname);
    }

    function label(control) {
        //  The visible text of the chosen option, so the preview is literally
        //  what the administrator selected.
        const el = $$(control).element;
        const sel = el.querySelector ? el.querySelector('select') : null;
        if (sel && sel.selectedIndex >= 0)
            return sel.options[sel.selectedIndex].text;
        return '';
    }

    function updatePreview() {
        const s = label('r-subject');
        const p = label('r-permission');
        const t = label('r-target');
        const box = document.getElementById('r-preview');
        if (!s || !p || !t) {
            box.textContent = '';
            return;
        }
        box.textContent = 'This rule will read:  ' + s.replace(/^(Group|Person): /, '') + ' ' + p + ' ' + t;
    }

    function renderRules() {
        const box = document.getElementById('r-list');
        box.innerHTML = '';
        const rules = data.rules || [];

        if (rules.length === 0) {
            //  Default-deny with no rules means nobody can sign in anywhere.
            //  Saying that plainly beats an empty list that looks like a
            //  loading failure.
            const d = document.createElement('div');
            d.className = 'tux-attention';
            d.textContent = 'There are no access rules, so nobody can sign in to any computer. '
                          + 'Add a rule above.';
            box.appendChild(d);
            return;
        }

        for (const r of rules) {
            const row = document.createElement('div');
            row.className = 'tux-detail-row';
            row.style.alignItems = 'center';

            const text = document.createElement('div');
            text.style.flex = '1';
            const sentence = document.createElement('div');
            sentence.textContent = r.sentence;
            if (!r.enabled)
                sentence.className = 'tux-muted';
            if (r.permission === 'DENY')
                sentence.className = (sentence.className ? sentence.className + ' ' : '') + 'tux-bad';
            text.appendChild(sentence);

            const sub = document.createElement('div');
            sub.className = 'tux-muted';
            sub.style.fontSize = '12px';
            sub.textContent = 'affects ' + r.computersCovered
                            + (r.computersCovered === 1 ? ' computer' : ' computers')
                            + (r.description ? '  —  ' + r.description : '');
            text.appendChild(sub);

            const toggle = document.createElement('button');
            toggle.textContent = r.enabled ? 'Turn off' : 'Turn on';
            toggle.onclick = async function () {
                const res = await Server.call(WS, 'setEnabled', {ruleId: r.ruleId, enabled: !r.enabled});
                if (res._Success)
                    await refresh();
            };

            const del = document.createElement('button');
            del.textContent = 'Delete';
            del.style.marginLeft = '6px';
            del.onclick = function () {
                Utils.yesNo('Delete rule',
                    'Delete this rule?\n\n' + r.sentence
                    + '\n\nPeople who had access only through this rule will lose it.',
                    async function () {
                        const res = await Server.call(WS, 'delete', {ruleId: r.ruleId});
                        if (res._Success) {
                            Utils.toast.success('Rule deleted');
                            await refresh();
                        }
                    });
            };

            row.appendChild(text);
            row.appendChild(toggle);
            row.appendChild(del);
            box.appendChild(row);
        }
    }

    async function refresh() {
        const res = await Server.call(WS, 'list');
        if (!res._Success)
            return;
        data = res;
        fillChoosers();
        renderRules();
        updatePreview();
    }

    $$('r-subject').onChange(updatePreview);
    $$('r-permission').onChange(updatePreview);
    $$('r-target').onChange(updatePreview);

    $$('r-add').onclick(async function () {
        const s = parsePair($$('r-subject').getValue());
        const t = parsePair($$('r-target').getValue());
        const p = $$('r-permission').getValue();
        if (!s || !t || !p) {
            Utils.showMessage('Incomplete', 'Choose who, what, and which computers.');
            return;
        }
        const res = await Server.call(WS, 'create', {
            permission: p,
            subjects: [{type: s.type, id: s.id}],
            targets:  [{type: t.type, id: t.id}]
        });
        if (res._Success) {
            Utils.toast.success('Rule added');
            await refresh();
        }
    });

    $$('x-check').onclick(async function () {
        const userId = Number($$('x-user').getValue());
        const computerId = Number($$('x-computer').getValue());
        if (!userId || !computerId) {
            Utils.showMessage('Incomplete', 'Choose a person and a computer.');
            return;
        }
        const res = await Server.call(WS, 'explain', {userId: userId, computerId: computerId});
        const box = document.getElementById('x-result');
        if (res._Success) {
            box.textContent = res.explanation;
            //  Colour by outcome so the answer is readable at a glance, but the
            //  sentence still carries the whole meaning on its own.
            box.className = res.explanation.indexOf('is allowed') >= 0 ? 'tux-ok' : 'tux-bad';
        }
    });

    await refresh();

})();
