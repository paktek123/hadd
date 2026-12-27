/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import { visit, click, currentURL, waitFor } from '@ember/test-helpers';
import { setupApplicationTest } from 'admin/tests/helpers';
import { setupSqlite } from 'api/test-support/helpers/sqlite';
import { setRunOptions } from 'ember-a11y-testing/test-support';

module('Acceptance | workers | controller-led', function (hooks) {
  setupApplicationTest(hooks);
  setupSqlite(hooks);

  const url = '/scopes/global/workers/new-controller-led';

  const allow = (server, workers) =>
    server.schema.scopes.find('global').update({
      authorized_collection_actions: { workers },
    });

  hooks.beforeEach(function () {
    setRunOptions({
      rules: {
        'color-contrast': {
          enabled: false,
        },
      },
    });
  });

  test('shows the activation token after creating', async function (assert) {
    allow(this.server, ['create:controller-led', 'list']);

    await visit(url);
    await click('[type="submit"]');
    // The request is made with adapter.ajax, which settling does not wait for
    await waitFor('[data-test-activation-token]');

    assert.dom('[data-test-activation-token]').includesText('neslat_test');
  });

  test('redirects without the permission', async function (assert) {
    allow(this.server, ['list']);

    await visit(url);

    assert.strictEqual(currentURL(), '/scopes/global/workers');
  });
});
