/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import {
  visit,
  click,
  currentURL,
  waitFor,
  settled,
} from '@ember/test-helpers';
import sinon from 'sinon';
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

  test('drops a token that arrives after the page is left', async function (assert) {
    allow(this.server, ['create:controller-led', 'list']);
    const adapter = this.owner.lookup('service:store').adapterFor('application');
    const ajax = adapter.ajax.bind(adapter);
    let respond;
    const stub = sinon.stub(adapter, 'ajax').callsFake((path, ...rest) =>
      path.endsWith(':controller-led')
        ? new Promise((resolve) => (respond = resolve))
        : ajax(path, ...rest),
    );

    await visit(url);
    await click('[type="submit"]');
    await visit('/scopes/global/workers');
    respond({ controller_generated_activation_token: 'neslat_test' });
    await settled();
    await visit(url);

    assert.dom('[data-test-activation-token]').doesNotExist();

    stub.restore();
  });

  test('redirects without the permission', async function (assert) {
    allow(this.server, ['list']);

    await visit(url);

    assert.strictEqual(currentURL(), '/scopes/global/workers');
  });
});
