/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import { visit, click, fillIn, currentURL } from '@ember/test-helpers';
import { setupApplicationTest } from 'admin/tests/helpers';
import { setupSqlite } from 'api/test-support/helpers/sqlite';
import { Response } from 'miragejs';
import { setRunOptions } from 'ember-a11y-testing/test-support';

module('Acceptance | access-requests', function (hooks) {
  setupApplicationTest(hooks);
  setupSqlite(hooks);

  let project;
  let url;

  hooks.beforeEach(function () {
    setRunOptions({
      rules: {
        'color-contrast': {
          enabled: false,
        },
      },
    });
    const org = this.server.create('scope', {
      type: 'org',
      scope: { id: 'global', type: 'global' },
    });
    project = this.server.create('scope', {
      type: 'project',
      scope: { id: org.id, type: 'org' },
    });
    url = `/scopes/${project.id}/access-requests`;
  });

  const createRequest = (server, attrs) =>
    server.create('access-request', {
      scope: { id: project.id, type: 'project' },
      ...attrs,
    });

  test('lists the access requests of a project', async function (assert) {
    const accessRequest = createRequest(this.server);

    await visit(url);

    assert.dom(`[data-test-access-request="${accessRequest.id}"]`).exists();
  });

  test('says when access requests are not enabled', async function (assert) {
    this.server.get('/access-requests', () => new Response(405, {}, {}));

    await visit(url);

    assert
      .dom('[data-test-no-access-requests]')
      .includesText('Access requests are not enabled');
  });

  test('approves a pending request of another user', async function (assert) {
    const accessRequest = createRequest(this.server);

    await visit(`${url}/${accessRequest.id}`);
    await click('[data-test-approve]');

    assert.strictEqual(
      this.server.schema.accessRequests.find(accessRequest.id).state,
      'approved',
    );
    assert.dom('[data-test-revoke]').exists();
  });

  test('does not approve when the shorter duration is invalid', async function (assert) {
    const accessRequest = createRequest(this.server);

    await visit(`${url}/${accessRequest.id}`);
    await fillIn('[name="approve_minutes"]', '0');
    await click('[data-test-approve]');

    assert.strictEqual(
      this.server.schema.accessRequests.find(accessRequest.id).state,
      'pending',
    );
  });

  test('creates a request for a target', async function (assert) {
    const target = this.server.create('target', { scope: project });

    await visit(`${url}/new`);
    await click(`input[value="${target.id}"]`);
    await fillIn('[name="justification"]', 'incident 42');
    await click('[type="submit"]');

    const [accessRequest] = this.server.schema.accessRequests.all().models;
    assert.deepEqual(accessRequest.grants, [
      `ids=${target.id};type=target;actions=authorize-session`,
    ]);
    assert.strictEqual(accessRequest.durationSeconds, 3600);
    assert.strictEqual(currentURL(), `${url}/${accessRequest.id}`);
  });
});
