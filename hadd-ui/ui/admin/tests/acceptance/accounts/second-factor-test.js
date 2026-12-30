/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import { visit, click, fillIn, currentURL } from '@ember/test-helpers';
import { setupApplicationTest } from 'admin/tests/helpers';
import { setupSqlite } from 'api/test-support/helpers/sqlite';
import { authenticateSession } from 'ember-simple-auth/test-support';
import { setRunOptions } from 'ember-a11y-testing/test-support';
import * as commonSelectors from 'admin/tests/helpers/selectors';

const URL = '/account/second-factor';

module('Acceptance | accounts | second factor', function (hooks) {
  setupApplicationTest(hooks);
  setupSqlite(hooks);

  hooks.beforeEach(function () {
    setRunOptions({ rules: { 'color-contrast': { enabled: false } } });
    this.calls = [];
    this.server.post('/accounts/:idMethod', (_, { params, requestBody }) => {
      const method = params.idMethod.split(':')[1];
      this.calls.push([method, JSON.parse(requestBody)]);
      if (method === 'start-mfa-enrolment') {
        return { secret: 'TESTSECRET', url: 'otpauth://totp/hadd:test' };
      }
      if (method === 'confirm-mfa-enrolment') {
        return { recovery_codes: ['aaaa-bbbb', 'cccc-dddd'] };
      }
      return {};
    });
    this.signIn = async (attrs) => {
      const account = this.server.create('account', {
        scope: this.server.schema.scopes.find('global'),
        authorized_actions: ['read', 'change-password'],
        ...attrs,
      });
      await authenticateSession({ isGlobal: true, account_id: account.id });
      return account;
    };
  });

  test('a second factor is set up and its secrets are shown once', async function (assert) {
    await this.signIn({ type: 'password' });
    await visit(URL);

    assert.strictEqual(currentURL(), URL);

    await fillIn('[name=password]', 'current password');
    await click('[data-test-second-factor-set-up]');
    assert.dom('[data-test-second-factor-secret]').includesText('TESTSECRET');

    await fillIn('[name=code]', '123456');
    await click('[type=submit]');
    assert.dom('[data-test-recovery-codes]').includesText('aaaa-bbbb');
    assert.dom('[data-test-second-factor-secret]').doesNotExist();

    await click('[data-test-second-factor-done]');
    assert.dom('[data-test-recovery-codes]').doesNotExist();
    assert.dom('[name=password]').hasValue('');
    assert.deepEqual(this.calls, [
      ['start-mfa-enrolment', { password: 'current password' }],
      [
        'confirm-mfa-enrolment',
        { password: 'current password', code: '123456' },
      ],
    ]);
  });

  test('a second factor is removed with a recovery code', async function (assert) {
    await this.signIn({ type: 'password' });
    await visit(URL);

    await fillIn('[name=password]', 'current password');
    await click('[data-test-toggle-recovery-code]');
    await fillIn('[name=removeCode]', 'aaaa-bbbb');
    await click('[data-test-second-factor-remove]');

    assert.deepEqual(this.calls, [
      [
        'remove-mfa',
        { password: 'current password', recovery_code: 'aaaa-bbbb' },
      ],
    ]);
  });

  test('other account types are not offered a second factor', async function (assert) {
    await this.signIn({ type: 'ldap' });
    await visit(URL);

    assert.dom('[data-test-second-factor-unavailable]').exists();
    assert.dom('[data-test-second-factor-set-up]').doesNotExist();
  });

  test('an administrator resets the second factor of an account', async function (assert) {
    const scope = this.server.create('scope', {
      type: 'org',
      scope: { id: 'global', type: 'global' },
    });
    const authMethod = this.server.create('auth-method', {
      scope,
      type: 'password',
    });
    const account = this.server.create('account', {
      scope,
      authMethod,
      type: 'password',
      authorized_actions: ['read', 'reset-mfa'],
    });
    await visit(
      `/scopes/${scope.id}/auth-methods/${authMethod.id}/accounts/${account.id}`,
    );

    this.owner.lookup('service:confirm').enabled = true;
    await click('[data-test-manage-account-auth-method] button');
    await click('[data-test-reset-second-factor]');
    await click(commonSelectors.MODAL_WARNING_CONFIRM_BTN);

    assert.deepEqual(this.calls, [['reset-mfa', {}]]);
  });
});
