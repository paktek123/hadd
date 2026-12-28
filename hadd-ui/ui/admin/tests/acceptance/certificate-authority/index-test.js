/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import { visit, click } from '@ember/test-helpers';
import { setupApplicationTest } from 'admin/tests/helpers';
import { setRunOptions } from 'ember-a11y-testing/test-support';

module('Acceptance | certificate-authority', function (hooks) {
  setupApplicationTest(hooks);

  const allow = (server, workers) =>
    server.schema.scopes.find('global').update({
      authorized_collection_actions: { workers },
    });

  hooks.beforeEach(function () {
    allow(this.server, [
      'read-certificate-authority',
      'reinitialize-certificate-authority',
    ]);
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

  test('offers no reinitialize without the permission', async function (assert) {
    allow(this.server, ['read-certificate-authority']);

    await visit('/scopes/global/certificate-authority');

    assert.dom('[data-test-certificate="current"]').exists();
    assert.dom('[data-test-reinitialize]').doesNotExist();
  });

  const LINK = 'a[href="/scopes/global/certificate-authority"]';

  test('lists the page in the navigation with the permission', async function (assert) {
    await visit('/scopes/global/scopes');

    assert.dom(LINK).exists();
  });

  test('leaves the page out of the navigation without the permission', async function (assert) {
    allow(this.server, ['list']);

    await visit('/scopes/global/scopes');

    assert.dom(LINK).doesNotExist();
  });
});
