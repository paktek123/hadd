/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import { visit } from '@ember/test-helpers';
import { setupApplicationTest } from 'admin/tests/helpers';
import { setRunOptions } from 'ember-a11y-testing/test-support';

module('Acceptance | billing', function (hooks) {
  setupApplicationTest(hooks);

  test('shows the monthly active users', async function (assert) {
    setRunOptions({
      rules: {
        'color-contrast': {
          enabled: false,
        },
      },
    });

    await visit('/scopes/global/billing');

    assert.dom('[data-test-month="2026-11"]').includesText('3');
  });
});
