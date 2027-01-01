/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import { click, currentURL, visit } from '@ember/test-helpers';
import { setupApplicationTest } from 'admin/tests/helpers';
import { setupSqlite } from 'api/test-support/helpers/sqlite';
import { setRunOptions } from 'ember-a11y-testing/test-support';

module('Acceptance | targets | connect', function (hooks) {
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
    const features = this.owner.lookup('service:features');
    features.enable('ssh-target');
    features.enable('rdp-target');
    url = `/scopes/${project.id}/targets`;
  });

  [
    ['tcp', 'hadd connect -target-id='],
    ['ssh', 'hadd connect ssh -target-id='],
    ['rdp', 'hadd connect rdp -target-id='],
    ['kubernetes', 'hadd connect kube -target-id='],
    ['http', 'hadd connect http -target-id='],
    ['postgres', 'hadd connect postgres -target-id='],
    ['mysql', 'hadd connect mysql -target-id='],
    ['mongodb', 'hadd connect mongo -target-id='],
    ['mssql', 'hadd connect -target-id='],
    ['redis', 'hadd connect redis -target-id='],
  ].forEach(([type, command]) => {
    test(`shows the command that connects to a ${type} target`, async function (assert) {
      const target = this.server.create('target', {
        type,
        scope: project,
        authorized_actions: ['read', 'authorize-session'],
      });

      await visit(url);
      await click(`[data-test-target-connect="${target.id}"]`);

      assert
        .dom('[data-test-target-connect-command]')
        .includesText(`${command}${target.id} -addr=`);
      assert.dom(`[data-test-target-request="${target.id}"]`).doesNotExist();

      await click('[data-test-target-connect-close]');

      assert.dom('[data-test-target-connect-modal]').doesNotExist();
    });
  });

  test('offers an access request for a target the user cannot connect to', async function (assert) {
    const target = this.server.create('target', {
      scope: project,
      authorized_actions: ['read'],
    });

    await visit(url);

    assert.dom(`[data-test-target-connect="${target.id}"]`).doesNotExist();

    await click(`[data-test-target-request="${target.id}"]`);

    assert.strictEqual(
      currentURL(),
      `/scopes/${project.id}/access-requests/new?target=${target.id}`,
    );
    assert.dom(`input[type="checkbox"][value="${target.id}"]`).isChecked();

    // Leaving discards the unsaved request while the store still exists
    await visit(url);
  });

  test('preselects nothing for a target that cannot be asked for here', async function (assert) {
    this.server.create('target', { scope: project });

    await visit(`/scopes/${project.id}/access-requests/new?target=t_unknown`);

    assert.dom('input[type="checkbox"]:checked').doesNotExist();

    await visit(url);
  });
});
