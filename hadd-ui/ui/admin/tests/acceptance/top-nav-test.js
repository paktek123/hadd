// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

import { module, test } from 'qunit';
import { visit } from '@ember/test-helpers';
import { setupApplicationTest } from 'admin/tests/helpers';
import { setupSqlite } from 'api/test-support/helpers/sqlite';

module('Acceptance | top navigation', function (hooks) {
  setupApplicationTest(hooks);
  setupSqlite(hooks);

  let projectScope;

  hooks.beforeEach(function () {
    const org = this.server.create('scope', {
      type: 'org',
      scope: { id: 'global', type: 'global' },
    });
    projectScope = this.server.create('scope', {
      type: 'project',
      scope: { id: org.id, type: 'org' },
    });
  });

  test('a project scope lists targets and sessions first, with no sidebar', async function (assert) {
    await visit(`/scopes/${projectScope.id}/targets`);

    const links = [...document.querySelectorAll('.hadd-scope-nav a')]
      .map((link) => link.getAttribute('href'))
      .slice(1, 3);

    assert.deepEqual(links, [
      `/scopes/${projectScope.id}/targets`,
      `/scopes/${projectScope.id}/sessions`,
    ]);
    assert.dom('.hadd-scope-nav a.active').hasText('Targets');
    assert.dom('.hadd-top-bar [data-test-side-nav-scope-dropdown]').exists();
    assert.dom('.hadd-top-bar [data-test-side-nav-user-dropdown]').exists();
    assert.dom('.hds-side-nav').doesNotExist();
  });

  test('only the link of the current section is marked as current', async function (assert) {
    const targets = `.hadd-scope-nav a[href="/scopes/${projectScope.id}/targets"]`;
    const sessions = `.hadd-scope-nav a[href="/scopes/${projectScope.id}/sessions"]`;

    await visit(`/scopes/${projectScope.id}/targets`);

    assert.dom(targets).hasAttribute('aria-current', 'true');
    assert.dom('.hadd-scope-nav [aria-current]').exists({ count: 1 });

    await visit(`/scopes/${projectScope.id}/sessions`);

    assert.dom(sessions).hasAttribute('aria-current', 'true');
    assert.dom(targets).doesNotHaveAttribute('aria-current');
  });
});
