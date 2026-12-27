/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import { visit, click } from '@ember/test-helpers';
import { setupApplicationTest } from 'admin/tests/helpers';
import { setRunOptions } from 'ember-a11y-testing/test-support';

module('Acceptance | certificate-authority', function (hooks) {
  setupApplicationTest(hooks);

  hooks.beforeEach(function () {
    setRunOptions({
      rules: {
        'color-contrast': {
          enabled: false,
        },
      },
    });
  });

  test('lists the root certificates', async function (assert) {
    await visit('/scopes/global/certificate-authority');

    assert.dom('[data-test-certificate="current"]').exists();
  });

  test('reinitializes after confirmation', async function (assert) {
    let body;
    this.server.post(
      '/workers:reinitialize-certificate-authority',
      (_, { requestBody }) => {
        body = JSON.parse(requestBody);
        return { certs: [] };
      },
    );

    await visit('/scopes/global/certificate-authority');
    await click('[data-test-reinitialize]');

    assert.strictEqual(body.scope_id, 'global');
  });
});
