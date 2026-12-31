/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import { visit, click } from '@ember/test-helpers';
import { setupApplicationTest } from 'admin/tests/helpers';
import { setupSqlite } from 'api/test-support/helpers/sqlite';
import { Response } from 'miragejs';
import { setRunOptions } from 'ember-a11y-testing/test-support';
import { authenticateSession } from 'ember-simple-auth/test-support';

module('Acceptance | runbook-runs', function (hooks) {
  setupApplicationTest(hooks);
  setupSqlite(hooks);

  hooks.beforeEach(function () {
    setRunOptions({ rules: { 'color-contrast': { enabled: false } } });
    const org = this.server.create('scope', {
      type: 'org',
      scope: { id: 'global', type: 'global' },
    });
    const project = this.server.create('scope', {
      type: 'project',
      scope: { id: org.id, type: 'org' },
    });
    this.url = `/scopes/${project.id}/runbook-runs`;
    this.items = [
      {
        id: 'rbap_1234567890',
        runbook_id: 'rb_1234567890',
        requester_id: 'u_requester',
        session_id: 's_1234567890',
        target_id: 'tssh_1234567890',
        status: 'pending',
        expiration_time: '2030-01-01T00:00:00Z',
      },
    ];
    this.reads = 0;
    this.decisions = [];
    this.server.get('/runbooks/runs', () => ({ items: this.items }));
    this.server.post('/runbooks/runs/:idMethod', (_, request) => {
      const { idMethod } = request.params;
      if (idMethod.endsWith(':read')) {
        this.reads++;
        return {
          id: 'rbap_1234567890',
          name: 'restart',
          parameters: [
            {
              name: 'SERVICE',
              value: ' <b>api</b>\n\u202e',
              default_value: '',
              has_default: true,
            },
          ],
        };
      }
      this.decisions.push(JSON.parse(request.requestBody).approve);
      this.items = [{ ...this.items[0], status: 'approved' }];
      return {};
    });
  });

  test('values are shown as quoted text and the run can be approved', async function (assert) {
    await visit(this.url);
    assert.dom('[data-test-run-shown]').doesNotExist();

    await click('[data-test-run-view]');
    assert
      .dom('[data-test-run-value]')
      .hasText('" <b>api</b>\\n\\u{202e}"');
    assert.dom('[data-test-run-value] b').doesNotExist();
    assert.dom('[data-test-run-default]').hasText('""');

    await click('[data-test-run-approve]');
    assert.deepEqual(this.decisions, [true]);
    assert.dom('[data-test-run-shown]').doesNotExist();
    assert.dom('[data-test-run-view]').doesNotExist();
  });

  test('a run that was read can be shown again without another read', async function (assert) {
    await visit(this.url);
    await click('[data-test-run-view]');
    await click('[data-test-run-view]');

    assert.strictEqual(this.reads, 1);
    assert.dom('[data-test-run-shown]').exists();
  });

  test('a run can be denied without reading it', async function (assert) {
    await visit(this.url);
    await click('[data-test-run-deny]');

    assert.deepEqual(this.decisions, [false]);
    assert.strictEqual(this.reads, 0);
  });

  test('users are not offered to decide their own run', async function (assert) {
    const account_id = this.server.schema.accounts.first().id;
    await authenticateSession({
      isGlobal: true,
      account_id,
      user_id: 'u_requester',
    });
    await visit(this.url);

    assert.dom('[data-test-run="rbap_1234567890"]').exists();
    assert.dom('[data-test-run-view]').doesNotExist();
    assert.dom('[data-test-run-deny]').doesNotExist();
  });

  test('a user without the list grant is told so', async function (assert) {
    this.server.get(
      '/runbooks/runs',
      () => new Response(403, {}, { status: 403, code: 'PermissionDenied' }),
    );
    await visit(this.url);

    assert.dom('[data-test-runs-forbidden]').exists();
  });
});
