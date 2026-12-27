/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import { visit, click } from '@ember/test-helpers';
import { setupApplicationTest } from 'admin/tests/helpers';
import { setRunOptions } from 'ember-a11y-testing/test-support';

module('Acceptance | keys', function (hooks) {
  setupApplicationTest(hooks);

  hooks.beforeEach(function () {
    setRunOptions({
      rules: {
        'color-contrast': {
          enabled: false,
        },
      },
    });
    this.server.schema.scopes.find('global').update({
      authorized_actions: ['read', 'list-keys', 'destroy-key-version'],
    });
  });

  test('destroys only an old key version', async function (assert) {
    let body;
    this.server.post('/scopes:destroy-key-version', (_, { requestBody }) => {
      body = JSON.parse(requestBody);
      return { state: 'pending' };
    });

    this.server.get('/scopes/:id', ({ scopes }, { params: { id } }) => {
      if (!id.endsWith(':list-keys')) return scopes.find(id);
      const versions = [
        { id: 'kdkv_1', version: 1 },
        { id: 'kdkv_2', version: 2 },
      ];
      return { items: [{ id: 'k_1', purpose: 'database', versions }] };
    });

    await visit('/scopes/global/keys');

    assert.dom('[data-test-destroy="kdkv_2"]').doesNotExist();

    await click('[data-test-destroy="kdkv_1"]');

    assert.deepEqual(body, { scope_id: 'global', key_version_id: 'kdkv_1' });
  });
});
