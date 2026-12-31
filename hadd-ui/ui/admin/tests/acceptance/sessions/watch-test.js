// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

import { module, test } from 'qunit';
import { click, visit } from '@ember/test-helpers';
import { setupApplicationTest } from 'admin/tests/helpers';
import { setupSqlite } from 'api/test-support/helpers/sqlite';
import { authenticateSession } from 'ember-simple-auth/test-support';
import { TYPE_TARGET_SSH } from 'api/models/target';

const WATCH = (id) => `[data-test-session-watch="${id}"]`;
const COMMAND = (name) => `[data-test-session-watch-command="${name}"]`;

module('Acceptance | sessions | watch', function (hooks) {
  setupApplicationTest(hooks);
  setupSqlite(hooks);

  let project, target, me, other;

  hooks.beforeEach(async function () {
    const org = this.server.create('scope', {
      type: 'org',
      scope: { id: 'global', type: 'global' },
    });
    project = this.server.create('scope', {
      type: 'project',
      scope: { id: org.id, type: org.type },
    });
    target = this.server.create('target', {
      scope: project,
      type: TYPE_TARGET_SSH,
    });
    me = this.server.create('user', { scopeId: 'global' });
    other = this.server.create('user', { scopeId: 'global' });
    await authenticateSession({
      isGlobal: true,
      account_id: this.server.schema.accounts.first().id,
      user_id: me.id,
    });
  });

  const create = (server, attrs) =>
    server.create('session', {
      scope: project,
      status: 'active',
      type: TYPE_TARGET_SSH,
      target,
      user: other,
      authorized_actions: ['read', 'observe', 'moderate'],
      ...attrs,
    });

  test('shows the commands the grants allow', async function (assert) {
    const both = create(this.server);
    const observeOnly = create(this.server, {
      authorized_actions: ['read', 'observe'],
    });

    await visit(`/scopes/${project.id}/sessions`);
    await click(WATCH(both.id));

    assert.dom(COMMAND('watch')).includesText(`watch -id ${both.id}`);
    assert.dom(COMMAND('moderate')).includesText(`moderate -id ${both.id}`);

    await click('[data-test-session-watch-close]');
    await click(WATCH(observeOnly.id));

    assert.dom(COMMAND('watch')).exists();
    assert.dom(COMMAND('moderate')).doesNotExist();
  });

  [
    { name: 'without the grant', attrs: { authorized_actions: ['read'] } },
    { name: 'for a session that is not ssh', attrs: { type: 'tcp' } },
    { name: 'for a canceling session', attrs: { status: 'canceling' } },
    { name: 'for the own session', own: true },
  ].forEach(({ name, attrs, own }) => {
    test(`offers nothing ${name}`, async function (assert) {
      const session = create(this.server, own ? { user: me } : attrs);

      await visit(`/scopes/${project.id}/sessions`);

      assert.dom(`[data-test-session="${session.id}"]`).exists();
      assert.dom(WATCH(session.id)).doesNotExist();
    });
  });
});
