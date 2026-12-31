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

module('Acceptance | guardrail-reviews', function (hooks) {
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
    this.url = `/scopes/${project.id}/guardrail-reviews`;
    this.review = {
      id: 'gr_1234567890',
      scope_id: project.id,
      rule_id: 'rule_1',
      target_id: 'ttcp_1',
      requester_id: 'u_requester',
      expire_time: '2030-01-01T00:00:00Z',
    };
    this.items = [this.review];
    this.command = 'rm -r <b>build</b>\u202e';
    this.masked = false;
    this.decisions = [];
    this.bodies = [];
    this.server.get('/guardrail-reviews', () => ({ items: this.items }));
    this.server.get('/guardrail-reviews/:id', () => ({
      ...this.review,
      command: this.command,
      command_masked: this.masked,
    }));
    this.server.post('/guardrail-reviews/:idMethod', (_, request) => {
      this.decisions.push(request.params.idMethod);
      this.bodies.push(JSON.parse(request.requestBody));
      this.items = [];
      return {};
    });
  });

  test('a command is shown as text and can be approved', async function (assert) {
    await visit(this.url);
    assert.dom('[data-test-review-command]').doesNotExist();

    await click('[data-test-review-view]');
    assert
      .dom('[data-test-review-command]')
      .hasText('rm -r <b>build</b>\\u{202e}');
    assert.dom('[data-test-review-command] b').doesNotExist();

    await click('[data-test-review-approve]');
    assert.deepEqual(this.decisions, ['gr_1234567890:approve']);
    assert.dom('[data-test-no-reviews]').exists();
    assert.dom('[data-test-review-command]').doesNotExist();
  });

  test('an analyzer review can be approved to run even if blocked', async function (assert) {
    this.review.rule_id = 'analyzer:hold';
    await visit(this.url);
    await click('[data-test-review-view]');
    assert.dom('[data-test-review-run-even-if-blocked]').isNotChecked();

    await click('[data-test-review-run-even-if-blocked]');
    await click('[data-test-review-approve]');
    assert.deepEqual(this.bodies, [{ run_even_if_blocked: true }]);
  });

  test('an analyzer approval does not cover a blocked command unless chosen', async function (assert) {
    this.review.rule_id = 'analyzer:hold';
    await visit(this.url);
    await click('[data-test-review-view]');
    await click('[data-test-review-run-even-if-blocked]');
    // Opening the review again starts from off.
    await click('[data-test-review-view]');
    assert.dom('[data-test-review-run-even-if-blocked]').isNotChecked();

    await click('[data-test-review-approve]');
    assert.deepEqual(this.bodies, [{}]);
  });

  test('other reviews do not offer to run a blocked command', async function (assert) {
    await visit(this.url);
    await click('[data-test-review-view]');
    assert.dom('[data-test-review-run-even-if-blocked]').doesNotExist();

    await click('[data-test-review-approve]');
    assert.deepEqual(this.bodies, [{}]);
  });

  test('a masked command can only be denied', async function (assert) {
    this.masked = true;
    await visit(this.url);
    await click('[data-test-review-view]');

    assert.dom('[data-test-review-approve]').doesNotExist();
    await click('[data-test-review-shown-deny]');
    assert.deepEqual(this.decisions, ['gr_1234567890:deny']);
  });

  test('users are not offered to decide their own review', async function (assert) {
    const account_id = this.server.schema.accounts.first().id;
    await authenticateSession({
      isGlobal: true,
      account_id,
      user_id: 'u_requester',
    });
    await visit(this.url);
    await click('[data-test-review-view]');

    assert.dom('[data-test-review-approve]').doesNotExist();
    assert.dom('[data-test-review-deny]').doesNotExist();
    assert.dom('[data-test-review-shown-deny]').doesNotExist();
  });

  test('a user without the list grant is told so', async function (assert) {
    this.server.get(
      '/guardrail-reviews',
      () => new Response(403, {}, { status: 403, code: 'PermissionDenied' }),
    );
    await visit(this.url);

    assert.dom('[data-test-reviews-forbidden]').exists();
  });
});
