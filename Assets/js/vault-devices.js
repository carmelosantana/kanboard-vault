/*
 * The paired devices page (Template/vault/devices.php). Loaded only there; no inline JS. Uses window.KBVault.api
 * (vault.js), which adds Kanboard's CSRF token. Every value is written with textContent.
 *
 *   [data-vault-form="device-start"]    shows the one-use pairing link in [data-vault-pair-link].
 *   [data-vault-form="device-approve"|"device-groups"]  {device_id, key_hash, groups: {id: read|write}, passphrase}, with
 *       data-vault-hw="1" also a fresh hardware-key assertion (window.KBVaultWebAuthn). The passphrase input is cleared
 *       whatever the answer.
 *   [data-vault-form="device-revoke"]   {device_id}; asks first.
 * A success loads the page again with its notice; a failure shows the message for its fixed reason. One request at a time.
 */
(function (win) {
  'use strict';

  var doc = win.document;

  function messages() {
    var el = doc.getElementById('vault-app');
    try {
      var m = JSON.parse((el && el.getAttribute('data-messages')) || '');
      return m && typeof m === 'object' ? m : {};
    } catch (e) {
      return {};
    }
  }

  function value(form, name) {
    var input = form.querySelector('[name="' + name + '"]');
    return input ? input.value : '';
  }

  function init() {
    var msgs = messages();
    var root = doc.querySelector('[data-vault-devices]');
    var status = doc.querySelector('[data-vault-device-status]');
    var busy = false;

    function say(text, ok) {
      if (!status) {
        return;
      }
      status.textContent = text;
      status.classList.toggle('vault-ok', ok);
      status.classList.toggle('vault-bad', !ok);
      status.hidden = false;
    }

    function failure(res) {
      var reason = res && typeof res.reason === 'string' ? res.reason : 'failed';
      return Object.prototype.hasOwnProperty.call(msgs, reason) ? msgs[reason] : msgs.failed || 'Error';
    }

    function again(notice) {
      var page = root ? root.getAttribute('data-vault-devices') : '';
      win.location.assign(page + (page.indexOf('?') < 0 ? '?' : '&') + 'vault_notice=' + notice);
    }

    // body: a promise of what to send, so a hardware-key touch can come first.
    function send(form, action, body, onOk) {
      busy = true;
      var button = form.querySelector('button[type="submit"]');
      if (button) {
        button.disabled = true;
      }
      say(msgs.working || '', true);
      body.then(function (data) {
        return win.KBVault.api(action, data);
      }, function (err) {
        return { ok: false, reason: err && typeof err.reason === 'string' ? err.reason : 'hw_cancelled' };
      }).then(function (res) {
        if (res && res.ok) {
          onOk(res);
        } else {
          say(failure(res), false);
          if (status && typeof status.scrollIntoView === 'function') {
            status.scrollIntoView({ block: 'nearest' });
          }
        }
      }).then(function () {
        busy = false;
        if (button) {
          button.disabled = false;
        }
      });
    }

    function each(name, onSubmit) {
      Array.prototype.forEach.call(doc.querySelectorAll('[data-vault-form="' + name + '"]'), function (form) {
        form.addEventListener('submit', function (ev) {
          ev.preventDefault();
          if (!busy) {
            onSubmit(form);
          }
        });
      });
    }

    function reach(action, notice) {
      return function (form) {
        var body = { device_id: value(form, 'device_id'), key_hash: value(form, 'key_hash'), groups: {}, passphrase: value(form, 'passphrase') };
        Array.prototype.forEach.call(form.querySelectorAll('[data-vault-group]'), function (select) {
          if (select.value !== '') {
            body.groups[select.getAttribute('data-vault-group')] = select.value;
          }
        });
        if (Object.keys(body.groups).length === 0) {
          say(msgs.device_groups_needed || '', false);
          return;
        }
        form.querySelector('[name="passphrase"]').value = '';
        var ready = Promise.resolve(body);
        if (form.getAttribute('data-vault-hw') === '1') {
          ready = win.KBVaultWebAuthn ? win.KBVaultWebAuthn.assertion('ceremony').then(function (a) {
            body.assertion = a;
            return body;
          }) : Promise.reject({ reason: 'hw_unsupported' });
        }
        send(form, action, ready, function () {
          again(notice);
        });
      };
    }

    each('device-start', function (form) {
      send(form, 'device_start', Promise.resolve({}), function (res) {
        var panel = doc.querySelector('[data-vault-pair-panel]');
        var link = doc.querySelector('[data-vault-pair-link]');
        if (!panel || !link || typeof res.link !== 'string') {
          say(msgs.failed || '', false);
          return;
        }
        link.textContent = res.link;
        panel.hidden = false;
        status.hidden = true;
      });
    });
    each('device-approve', reach('device_approve', 'device_added'));
    each('device-groups', reach('device_groups', 'device_changed_ok'));
    each('device-revoke', function (form) {
      if (win.confirm(msgs.confirm_device_revoke || '')) {
        send(form, 'device_revoke', Promise.resolve({ device_id: value(form, 'device_id') }), function () {
          again('device_removed');
        });
      }
    });
  }

  if (doc && typeof doc.querySelector === 'function') {
    if (doc.readyState === 'loading') {
      doc.addEventListener('DOMContentLoaded', init);
    } else {
      init();
    }
  }
})(window);
