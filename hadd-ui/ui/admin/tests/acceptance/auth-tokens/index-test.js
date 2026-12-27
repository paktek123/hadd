/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import { visit, click } from '@ember/test-helpers';
import { setupApplicationTest } from 'admin/tests/helpers';
import { Response } from 'miragejs';
import { setRunOptions } from 'ember-a11y-testing/test-support';

module('Acceptance | auth-tokens', function (hooks) {
  setupApplicationTest(hooks);

  const url = '/scopes/global/auth-tokens';
  let authToken;

  hooks.beforeEach(function () {
    setRunOptions({
      rules: {
        'color-contrast': {
          enabled: false,
        },
      },
    });
    authToken = this.server.create('auth-token', {
      id: 'at_1234567890',
      scope: { id: 'global', type: 'global' },
      user_id: 'u_1234567890',
      authorized_actions: ['read', 'delete'],
    });
  });

  test('lists the auth tokens of a scope', async function (assert) {
    await visit(url);

    assert.dom(`[data-test-auth-token="${authToken.id}"]`).exists();
  });

  test('revokes an auth token', async function (assert) {
    let revoked;
    this.server.del('/auth-tokens/:id', (_, { params: { id } }) => {
      revoked = id;
      return new Response(204);
    });

    await visit(url);
    await click(`[data-test-revoke="${authToken.id}"]`);

    assert.strictEqual(revoked, authToken.id);
  });
});
