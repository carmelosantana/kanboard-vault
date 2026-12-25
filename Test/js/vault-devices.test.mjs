// node --test Vault/Test/js — zero-dependency. The paired devices page with vault-devices.js in a vm context, KBVault.api
// stubbed. VaultDeviceControllerTest checks that the rendered template has the attributes used here.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { Doc, parseInto, flush } from './fake-dom.mjs';

const path = (p) => fileURLToPath(new URL('../../' + p, import.meta.url));
const MESSAGES = { failed: 'Failed.', working: 'Working…', unlock_failed: 'Wrong passphrase.', device_groups_needed: 'Choose a group.', confirm_device_revoke: 'Remove?', hw_cancelled: 'Cancelled.' };

function page(hw = '') {
  return `<div id="vault-app" data-messages='${JSON.stringify(MESSAGES)}'></div>
<div data-vault-devices="/?controller=VaultDeviceController&action=index&plugin=Vault">
<p data-vault-device-status hidden></p>
<form data-vault-form="device-approve"${hw}><input type="hidden" name="device_id" value="7"><input type="hidden" name="key_hash" value="abc">
<select name="groups[3]" data-vault-group="3"></select><select name="groups[4]" data-vault-group="4"></select>
<input type="password" name="passphrase"><button type="submit">Pair</button></form>
<form data-vault-form="device-revoke"><input type="hidden" name="device_id" value="7"><button type="submit">Remove</button></form>
<form data-vault-form="device-start"><button type="submit">Get a link</button></form>
<div data-vault-pair-panel hidden><code data-vault-pair-link></code></div></div>`;
}

function load({ api = () => ({ ok: true }), confirm = () => true, hw = '', assertion } = {}) {
  const doc = new Doc();
  parseInto(doc, doc.body, page(hw));
  const calls = [];
  const went = [];
  const window = {
    document: doc,
    confirm,
    location: { assign: (u) => went.push(u) },
    KBVault: { api: (action, body) => { calls.push({ action, body: JSON.parse(JSON.stringify(body)) }); return Promise.resolve(api(action, body)); } },
  };
  if (assertion) {
    window.KBVaultWebAuthn = { assertion };
  }
  vm.runInContext(readFileSync(path('Assets/js/vault-devices.js'), 'utf8'), vm.createContext({ window }), { filename: 'vault-devices.js' });
  const q = (s) => doc.querySelector(s);
  return { q, calls, went, status: () => q('[data-vault-device-status]').textContent };
}

function choose(q, groups, pass = 'a passphrase') {
  for (const [id, v] of Object.entries(groups)) {
    q(`[data-vault-group="${id}"]`).value = v;
  }
  q('[name="passphrase"]').value = pass;
}

test('approve sends the shown key, only the chosen groups and the passphrase, then loads the page with its notice', async () => {
  const { q, calls, went } = load();
  choose(q, { 3: 'write', 4: '' });
  q('[data-vault-form="device-approve"]').dispatch('submit');
  assert.equal(q('[name="passphrase"]').value, '', 'cleared at once');
  await flush();
  assert.deepEqual(calls, [{ action: 'device_approve', body: { device_id: '7', key_hash: 'abc', groups: { 3: 'write' }, passphrase: 'a passphrase' } }]);
  assert.deepEqual(went, ['/?controller=VaultDeviceController&action=index&plugin=Vault&vault_notice=device_added']);
});

test('no chosen group asks for one and sends nothing', async () => {
  const { q, calls, status } = load();
  choose(q, { 3: '', 4: '' });
  q('[data-vault-form="device-approve"]').dispatch('submit');
  await flush();
  assert.deepEqual([calls, status()], [[], 'Choose a group.']);
});

test('a refusal says why, stays on the page and frees the form', async () => {
  const { q, calls, went, status } = load({ api: () => ({ ok: false, reason: 'unlock_failed' }) });
  for (let i = 1; i <= 2; i++) {
    choose(q, { 3: 'read', 4: '' });
    q('[data-vault-form="device-approve"]').dispatch('submit');
    await flush();
    assert.deepEqual([calls.length, went, status()], [i, [], 'Wrong passphrase.']);
  }
});

test('with hardware keys a touch goes with it, and a cancelled touch sends nothing', async () => {
  const good = load({ hw: ' data-vault-hw="1"', assertion: (p) => Promise.resolve({ purpose: p }) });
  choose(good.q, { 3: 'read', 4: '' });
  good.q('[data-vault-form="device-approve"]').dispatch('submit');
  await flush();
  assert.deepEqual(good.calls[0].body.assertion, { purpose: 'ceremony' });

  const bad = load({ hw: ' data-vault-hw="1"', assertion: () => Promise.reject(new Error('x')) });
  choose(bad.q, { 3: 'read', 4: '' });
  bad.q('[data-vault-form="device-approve"]').dispatch('submit');
  await flush();
  assert.deepEqual([bad.calls, bad.status()], [[], 'Cancelled.']);
});

test('remove asks first', async () => {
  let yes = false;
  const { q, calls, went } = load({ confirm: () => yes });
  q('[data-vault-form="device-revoke"]').dispatch('submit');
  await flush();
  assert.equal(calls.length, 0);
  yes = true;
  q('[data-vault-form="device-revoke"]').dispatch('submit');
  await flush();
  assert.deepEqual(calls, [{ action: 'device_revoke', body: { device_id: '7' } }]);
  assert.match(went[0], /vault_notice=device_removed$/);
});

test('the pairing link is shown as text', async () => {
  const { q } = load({ api: () => ({ ok: true, link: 'powerbank-keys://pair?u=<b>' }) });
  q('[data-vault-form="device-start"]').dispatch('submit');
  await flush();
  assert.equal(q('[data-vault-pair-link]').textContent, 'powerbank-keys://pair?u=<b>');
  assert.equal(q('[data-vault-pair-panel]').hidden, false);
});
