/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import { visit, click, fillIn, currentURL } from '@ember/test-helpers';
import { setupApplicationTest } from 'admin/tests/helpers';
import { setRunOptions } from 'ember-a11y-testing/test-support';

module('Acceptance | runbooks', function (hooks) {
  setupApplicationTest(hooks);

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
    url = `/scopes/${project.id}/runbooks`;
  });

  const createRunbook = (server) =>
    server.create('runbook', {
      scope: { id: project.id, type: 'project' },
    });

  test('lists the runbooks of a scope', async function (assert) {
    const runbook = createRunbook(this.server);

    await visit(url);

    assert.dom(`[data-test-runbook="${runbook.id}"]`).exists();
  });

  test('creates a runbook with a parameter', async function (assert) {
    await visit(`${url}/new`);
    await fillIn('[name="name"]', 'restart');
    await fillIn(
      '[name="commit_sha"]',
      '0123456789012345678901234567890123456789',
    );
    await fillIn('[name="script_path"]', 'scripts/restart.sh');
    await click('[name="all_targets"]');
    await click('[data-test-add-parameter]');
    await fillIn('[name="parameter_name"]', 'service');
    await fillIn('[name="parameter_regex"]', '[a-z]+');
    await click('[type="submit"]');

    const [runbook] = this.server.schema.runbooks.all().models;
    assert.strictEqual(runbook.name, 'restart');
    assert.strictEqual(runbook.parameters[0].regex, '[a-z]+');
    assert.strictEqual(currentURL(), `${url}/${runbook.id}`);
  });

  test('deletes a runbook', async function (assert) {
    const runbook = createRunbook(this.server);

    await visit(`${url}/${runbook.id}`);
    await click('[data-test-delete]');

    assert.strictEqual(this.server.schema.runbooks.all().models.length, 0);
  });
});
