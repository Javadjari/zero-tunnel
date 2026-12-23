const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

const reverse = ['backpack', 'rathole', 'frp', 'frp-tcp', 'frp-ws', 'chisel', 'frp-quic', 'frp-kcp'];
const protocols = [...reverse, 'ssh', 'ssh-async', 'ssh-paramiko', 'hedioum'];
const script = fs.readFileSync(path.join(__dirname, '../scripts/web/console-ui.js'), 'utf8');

test('quick setup submits a distinct callback for every reverse protocol', async () => {
    for (const host of ['192.0.2.1', '2001:db8::1']) {
        const fields = new Map([['callback_ip', host]]);
        for (const [index, protocol] of protocols.entries()) {
            fields.set('pick-' + protocol, 'on');
            fields.set('socks-' + protocol, String(10801 + index));
            fields.set('exit-' + protocol, 'exit');
            if (reverse.includes(protocol)) fields.set('callback-' + protocol, String(50329 + index));
        }
        let payload;
        const context = vm.createContext({
            state: { protocols: protocols.map(id => ({ id })), demo: false },
            $: () => ({ reportValidity: () => true }),
            FormData: function () { return fields; },
            perform: async (action, data) => {
                assert.equal(action, 'quick_add');
                payload = data;
                return { paths: [] };
            },
            modal() {}, table() {}, btn() {}, refresh() {},
        });
        vm.runInContext(script, context);
        vm.runInContext("quickDraft = {name: 'server', address: '192.0.2.2:9444'}; quickPortErrors = () => {};", context);
        await vm.runInContext('quickSubmit()', context);
        assert.equal(payload.paths.length, protocols.length);
        const endpoint = host.includes(':') ? '[' + host + ']' : host;
        for (const [index, protocol] of protocols.entries()) {
            const row = payload.paths.find(item => item.protocol === protocol);
            assert.equal(row.port, 10801 + index);
            assert.equal(row.callback, reverse.includes(protocol) ? endpoint + ':' + (50329 + index) : undefined);
        }
    }
});
