// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

import { module, test } from 'qunit';
import {
  click,
  currentURL,
  triggerKeyEvent,
  visit,
  waitUntil,
} from '@ember/test-helpers';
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

  test('a project scope lists targets, sessions and requests first, with no sidebar', async function (assert) {
    await visit(`/scopes/${projectScope.id}/targets`);

    const links = [...document.querySelectorAll('.hadd-scope-nav a')]
      .map((link) => link.getAttribute('href'))
      .slice(1, 4);

    assert.deepEqual(links, [
      `/scopes/${projectScope.id}/targets`,
      `/scopes/${projectScope.id}/sessions`,
      `/scopes/${projectScope.id}/access-requests`,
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

  test('the other project links are in the Admin group', async function (assert) {
    const toggle = '[data-test-scope-nav-admin]';
    const roles = `.hadd-scope-nav a[href="/scopes/${projectScope.id}/roles"]`;

    await visit(`/scopes/${projectScope.id}/targets`);

    assert.dom(toggle).hasAttribute('aria-expanded', 'false');
    assert.dom(roles).isNotVisible();

    await click(toggle);

    assert.dom(toggle).hasAttribute('aria-expanded', 'true');
    assert.dom(roles).isVisible();

    await click(roles);

    // It stays open on a page it links to
    assert.dom(toggle).hasAttribute('aria-expanded', 'true');
    assert.dom(roles).hasAttribute('aria-current', 'true');
  });

  test('there is no Admin group outside a project', async function (assert) {
    await visit('/scopes/global/scopes');

    assert.dom('[data-test-scope-nav-admin]').doesNotExist();
    assert.dom('.hadd-scope-nav a[href="/scopes/global/users"]').isVisible();
  });

  test('Cmd or Ctrl K opens the target search from another page', async function (assert) {
    this.server.create('target', { scope: projectScope });
    const search = '[data-target-search]';

    await visit(`/scopes/${projectScope.id}/sessions`);
    await triggerKeyEvent(document.body, 'keydown', 'K', { ctrlKey: true });
    await waitUntil(() => document.activeElement?.matches(search), {
      timeout: 5000,
    });

    assert.strictEqual(currentURL(), `/scopes/${projectScope.id}/targets`);
    assert.dom(search).isFocused();
  });

  test('Ctrl K in a text field does not leave the page', async function (assert) {
    const url = `/scopes/${projectScope.id}/access-requests/new`;

    await visit(url);
    await triggerKeyEvent('[name="justification"]', 'keydown', 'K', {
      ctrlKey: true,
    });

    assert.strictEqual(currentURL(), url);

    // Leaving discards the unsaved request while the store still exists
    await visit(`/scopes/${projectScope.id}/targets`);
  });
});
