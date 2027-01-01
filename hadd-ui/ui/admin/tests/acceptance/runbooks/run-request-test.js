/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import { visit, click, fillIn } from '@ember/test-helpers';
import { setupApplicationTest } from 'admin/tests/helpers';
import { setupSqlite } from 'api/test-support/helpers/sqlite';
import { setRunOptions } from 'ember-a11y-testing/test-support';
import { Response } from 'miragejs';

module('Acceptance | runbooks | request a run', function (hooks) {
  setupApplicationTest(hooks);
  setupSqlite(hooks);

  hooks.beforeEach(function () {
    setRunOptions({ rules: { 'color-contrast': { enabled: false } } });
    const org = this.server.create('scope', {
      type: 'org',
      scope: { id: 'global', type: 'global' },
    });
    const project = (this.project = this.server.create('scope', {
      type: 'project',
      scope: { id: org.id, type: 'org' },
    }));
    this.createRunbook = (authorized_actions) =>
      this.server.create('runbook', {
        scope: { id: project.id, type: 'project' },
        authorized_actions,
        selector: { all_targets: true },
        parameters: [
          { name: 'SERVICE', type: 'string', regex: '[a-z]+', required: true },
          {
            name: 'LINES',
            type: 'int',
            min: '1',
            max: '10',
            default: '5',
            has_default: true,
          },
        ],
      });
    this.url = (runbook) => `/scopes/${project.id}/runbooks/${runbook.id}`;

    this.authorized = 0;
    this.requests = [];
    this.server.post('/targets/:idMethod', () => {
      this.authorized++;
      return { session_id: 's_1234567890', authorization_token: 'fake-token' };
    });
    this.server.post('/runbooks/:idMethod', (_, request) => {
      this.requests.push({
        method: request.params.idMethod.split(':')[1],
        body: JSON.parse(request.requestBody),
      });
      return { run_id: 'rbap_1234567890' };
    });
    this.server.get('/runbooks/runs', () => ({ items: [] }));
  });

  test('a run is requested on a session the user authorized', async function (assert) {
    await visit(this.url(this.createRunbook(['read', 'execute'])));

    await fillIn('[name="SERVICE"]', 'api');
    await fillIn('[name="session_id"]', 's_mine');
    await click('[data-test-run-request] [type="submit"]');

    assert.strictEqual(this.authorized, 0);
    assert.deepEqual(this.requests, [
      {
        method: 'execute',
        body: {
          session_id: 's_mine',
          parameters: { SERVICE: 'api', LINES: '5' },
          ttl_seconds: 3600,
        },
      },
    ]);
    assert.dom('[data-test-requested-run-id]').hasText('rbap_1234567890');
    assert
      .dom('[data-test-requested-run-status]')
      .hasText('Waiting for approval');
    assert.dom('[data-test-runs-link]').exists();
  });

  test('bad values are refused before anything is sent', async function (assert) {
    await visit(this.url(this.createRunbook(['execute'])));

    await fillIn('[name="SERVICE"]', 'Not Valid');
    await fillIn('[name="LINES"]', '11');
    await fillIn('[name="ttl"]', '20000');
    await click('[data-test-run-request] [type="submit"]');

    assert.dom('[data-test-field-error="SERVICE"]').exists();
    assert.dom('[data-test-field-error="LINES"]').exists();
    assert.dom('[data-test-ttl-error]').exists();
    assert.strictEqual(this.requests.length, 0);
  });

  test('an error never repeats a value', async function (assert) {
    this.server.post(
      '/runbooks/:idMethod',
      () => new Response(400, {}, { status: 400, message: 'bad secretvalue' }),
    );
    await visit(this.url(this.createRunbook(['execute'])));

    await fillIn('[name="SERVICE"]', 'secretvalue');
    await fillIn('[name="session_id"]', 's_mine');
    await click('[data-test-run-request] [type="submit"]');

    assert
      .dom('[data-test-request-error]')
      .hasText('The run could not be requested.');
  });

  test('without the execute action there is no form', async function (assert) {
    await visit(this.url(this.createRunbook(['read'])));

    assert.dom('[data-test-parameter]').exists();
    assert.dom('[data-test-run-request]').doesNotExist();
  });

  test('a session token is never shown or stored', async function (assert) {
    const target = this.server.create('target', {
      type: 'ssh',
      scope: this.project,
    });
    const runbook = this.createRunbook(['execute']);
    await visit(this.url(runbook));

    await fillIn('[name="SERVICE"]', 'api');
    await fillIn('[name="target"]', target.id);
    await click('[data-test-run-request] [type="submit"]');

    assert.strictEqual(this.authorized, 1);
    assert.strictEqual(this.requests[0].body.session_id, 's_1234567890');
    assert.dom(this.element).doesNotIncludeText('fake-token');
    const stored = JSON.stringify([{ ...localStorage }, { ...sessionStorage }]);
    assert.notOk(stored.includes('fake-token'));
  });
});
