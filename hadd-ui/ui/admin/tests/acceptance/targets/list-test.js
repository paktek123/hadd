/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: BUSL-1.1
 */

import { module, test } from 'qunit';
import {
  visit,
  click,
  fillIn,
  waitFor,
  currentRouteName,
  currentURL,
  select,
  triggerKeyEvent,
} from '@ember/test-helpers';
import { setupApplicationTest } from 'admin/tests/helpers';
import { setupSqlite } from 'api/test-support/helpers/sqlite';
import {
  TYPE_TARGET_TCP,
  TYPE_TARGET_SSH,
  TYPE_TARGET_RDP,
} from 'api/models/target';
import {
  STATUS_SESSION_ACTIVE,
  STATUS_SESSION_TERMINATED,
} from 'api/models/session';
import * as commonSelectors from 'admin/tests/helpers/selectors';
import * as selectors from './selectors';
import { faker } from '@faker-js/faker';
import { setRunOptions } from 'ember-a11y-testing/test-support';

module('Acceptance | targets | list', function (hooks) {
  setupApplicationTest(hooks);
  setupSqlite(hooks);

  let featuresService;
  const NAME_VALUES_ARRAY = ['Alpha', 'Beta', 'Delta', 'Epsilon', 'Gamma'];
  const ID_VALUES_ARRAY = ['i_0001', 'i_0010', 'i_0100', 'i_1000', 'i_10000'];
  const CREATED_TIME_VALUES_ARRAY = [
    '2020-01-01T00:01:00.000Z',
    '2020-01-01T00:00:10.000Z',
    '2020-01-01T00:00:01.000Z',
    '2020-01-01T00:00:00.100Z',
    '2020-01-01T00:00:00.010Z',
  ];

  const instances = {
    scopes: {
      org: null,
      project: null,
    },
    tcpTarget: null,
    sshTarget: null,
    session: null,
    rdpTarget: null,
  };

  const urls = {
    orgScope: null,
    projectScope: null,
    targets: null,
    sessions: null,
    tcpTarget: null,
    sshTarget: null,
    rdpTarget: null,
  };

  hooks.beforeEach(async function () {
    instances.scopes.org = this.server.create('scope', {
      type: 'org',
      scope: { id: 'global', type: 'global' },
    });
    instances.scopes.project = this.server.create('scope', {
      type: 'project',
      scope: { id: instances.scopes.org.id, type: 'org' },
    });
    instances.tcpTarget = this.server.create('target', {
      type: TYPE_TARGET_TCP,
      scope: instances.scopes.project,
    });
    instances.sshTarget = this.server.create('target', {
      id: 'target-0',
      type: TYPE_TARGET_SSH,
      scope: instances.scopes.project,
    });
    instances.session = this.server.create('session', {
      targetId: instances.sshTarget.id,
      scope: instances.scopes.project,
      status: STATUS_SESSION_ACTIVE,
    });
    instances.rdpTarget = this.server.create('target', {
      type: TYPE_TARGET_RDP,
      scope: instances.scopes.project,
    });
    urls.orgScope = `/scopes/${instances.scopes.org.id}/scopes`;
    urls.projectScope = `/scopes/${instances.scopes.project.id}`;
    urls.targets = `${urls.projectScope}/targets`;
    urls.sessions = `${urls.projectScope}/sessions`;
    urls.tcpTarget = `${urls.targets}/${instances.tcpTarget.id}`;
    urls.sshTarget = `${urls.targets}/${instances.sshTarget.id}`;
    urls.rdpTarget = `${urls.targets}/${instances.rdpTarget.id}`;

    featuresService = this.owner.lookup('service:features');
    featuresService.enable('ssh-target');
    featuresService.enable('rdp-target');
  });

  test('can navigate to targets with proper authorization', async function (assert) {
    setRunOptions({
      rules: {
        'color-contrast': {
          // [ember-a11y-ignore]: axe rule "color-contrast" automatically ignored on 2025-08-01
          enabled: false,
        },
      },
    });

    await visit(urls.orgScope);

    await click(commonSelectors.HREF(urls.projectScope));

    assert.true(
      instances.scopes.project.authorized_collection_actions.targets.includes(
        'list',
      ),
    );
    assert.true(
      instances.scopes.project.authorized_collection_actions.targets.includes(
        'create',
      ),
    );
    assert.dom(commonSelectors.HREF(urls.targets)).isVisible();
  });

  test('user cannot navigate to index without either list or create actions', async function (assert) {
    instances.scopes.project.authorized_collection_actions.targets = [];
    await visit(urls.orgScope);

    await click(commonSelectors.HREF(urls.projectScope));

    assert.false(
      instances.scopes.project.authorized_collection_actions.targets.includes(
        'list',
      ),
    );
    assert.false(
      instances.scopes.project.authorized_collection_actions.targets.includes(
        'create',
      ),
    );
    assert
      .dom(commonSelectors.SIDEBAR_NAV_CONTENT)
      .doesNotIncludeText('Targets');
  });

  test('user can navigate to index with only create action', async function (assert) {
    setRunOptions({
      rules: {
        'color-contrast': {
          // [ember-a11y-ignore]: axe rule "color-contrast" automatically ignored on 2025-08-01
          enabled: false,
        },
      },
    });

    instances.scopes.project.authorized_collection_actions.targets =
      instances.scopes.project.authorized_collection_actions.targets.filter(
        (item) => item !== 'list',
      );
    await visit(urls.orgScope);

    await click(commonSelectors.HREF(urls.projectScope));

    assert.true(
      instances.scopes.project.authorized_collection_actions.targets.includes(
        'create',
      ),
    );
    assert.false(
      instances.scopes.project.authorized_collection_actions.targets.includes(
        'list',
      ),
    );
    assert.dom(commonSelectors.HREF(urls.targets)).isVisible();
  });

  test('user can navigate to index with only list action', async function (assert) {
    setRunOptions({
      rules: {
        'color-contrast': {
          // [ember-a11y-ignore]: axe rule "color-contrast" automatically ignored on 2025-08-01
          enabled: false,
        },
      },
    });

    instances.scopes.project.authorized_collection_actions.targets =
      instances.scopes.project.authorized_collection_actions.targets.filter(
        (item) => item !== 'create',
      );
    await visit(urls.orgScope);

    await click(commonSelectors.HREF(urls.projectScope));

    assert.false(
      instances.scopes.project.authorized_collection_actions.targets.includes(
        'create',
      ),
    );
    assert.true(
      instances.scopes.project.authorized_collection_actions.targets.includes(
        'list',
      ),
    );
    assert.dom(commonSelectors.HREF(urls.targets)).isVisible();
  });

  test('user can search for a specific target by id', async function (assert) {
    setRunOptions({
      rules: {
        'color-contrast': {
          // [ember-a11y-ignore]: axe rule "color-contrast" automatically ignored on 2025-08-01
          enabled: false,
        },
      },
    });

    await visit(urls.projectScope);

    await click(commonSelectors.HREF(urls.targets));

    assert.dom(commonSelectors.HREF(urls.tcpTarget)).isVisible();
    assert.dom(commonSelectors.HREF(urls.sshTarget)).isVisible();
    assert.dom(commonSelectors.HREF(urls.rdpTarget)).isVisible();

    await fillIn(commonSelectors.SEARCH_INPUT, instances.sshTarget.id);
    await waitFor(commonSelectors.HREF(urls.tcpTarget), { count: 0 });
    await waitFor(commonSelectors.HREF(urls.rdpTarget), { count: 0 });

    assert.dom(commonSelectors.HREF(urls.sshTarget)).isVisible();
    assert.dom(commonSelectors.HREF(urls.tcpTarget)).doesNotExist();
    assert.dom(commonSelectors.HREF(urls.rdpTarget)).doesNotExist();
  });

  test('user can search for a target by one of its aliases', async function (assert) {
    setRunOptions({
      rules: {
        'color-contrast': {
          enabled: false,
        },
      },
    });
    this.server.create('alias', {
      scope: this.server.schema.scopes.find('global'),
      destination_id: instances.tcpTarget.id,
      value: 'prod-db',
    });

    await visit(urls.projectScope);

    await click(commonSelectors.HREF(urls.targets));

    assert
      .dom(selectors.TABLE_ALIASES(instances.tcpTarget.id))
      .hasText('prod-db');
    assert.dom(selectors.TABLE_ALIASES(instances.sshTarget.id)).doesNotExist();

    await fillIn(commonSelectors.SEARCH_INPUT, 'prod-db');
    await waitFor(commonSelectors.HREF(urls.sshTarget), { count: 0 });
    await waitFor(commonSelectors.HREF(urls.rdpTarget), { count: 0 });

    await click(commonSelectors.HREF(urls.tcpTarget));

    assert.strictEqual(currentURL(), urls.tcpTarget);
  });

  test('aliases are neither shown nor searched without permission to list them', async function (assert) {
    setRunOptions({
      rules: {
        'color-contrast': {
          enabled: false,
        },
      },
    });
    const globalScope = this.server.schema.scopes.find('global');
    globalScope.authorized_collection_actions.aliases = [];
    this.server.create('alias', {
      scope: globalScope,
      destination_id: instances.tcpTarget.id,
      value: 'prod-db',
    });

    await visit(urls.projectScope);

    await click(commonSelectors.HREF(urls.targets));

    assert.dom(selectors.TABLE_ALIASES(instances.tcpTarget.id)).doesNotExist();

    await fillIn(commonSelectors.SEARCH_INPUT, 'prod-db');
    await waitFor(selectors.NO_RESULTS_MSG, { count: 1 });

    assert.dom(commonSelectors.HREF(urls.tcpTarget)).doesNotExist();
  });

  test('user can search for targets and get no results', async function (assert) {
    setRunOptions({
      rules: {
        'color-contrast': {
          // [ember-a11y-ignore]: axe rule "color-contrast" automatically ignored on 2025-08-01
          enabled: false,
        },
      },
    });

    await visit(urls.projectScope);

    await click(commonSelectors.HREF(urls.targets));

    assert.dom(commonSelectors.HREF(urls.tcpTarget)).isVisible();
    assert.dom(commonSelectors.HREF(urls.sshTarget)).isVisible();
    assert.dom(commonSelectors.HREF(urls.rdpTarget)).isVisible();

    await fillIn(
      commonSelectors.SEARCH_INPUT,
      'fake target that does not exist',
    );
    await waitFor(selectors.NO_RESULTS_MSG, { count: 1 });

    assert.dom(commonSelectors.HREF(urls.sshTarget)).doesNotExist();
    assert.dom(commonSelectors.HREF(urls.tcpTarget)).doesNotExist();
    assert.dom(commonSelectors.HREF(urls.rdpTarget)).doesNotExist();
    assert.dom(selectors.NO_RESULTS_MSG).includesText('No results found');
  });

  test('user can filter for targets by type', async function (assert) {
    setRunOptions({
      rules: {
        'color-contrast': {
          // [ember-a11y-ignore]: axe rule "color-contrast" automatically ignored on 2025-08-01
          enabled: false,
        },
      },
    });

    await visit(urls.projectScope);

    await click(commonSelectors.HREF(urls.targets));

    assert.dom(commonSelectors.HREF(urls.tcpTarget)).isVisible();
    assert.dom(commonSelectors.HREF(urls.sshTarget)).isVisible();
    assert.dom(commonSelectors.HREF(urls.rdpTarget)).isVisible();

    assert
      .dom(selectors.TARGET_TYPE_CHIP('all'))
      .hasAttribute('aria-pressed', 'true');

    await click(selectors.TARGET_TYPE_CHIP('tcp'));

    assert
      .dom(selectors.TARGET_TYPE_CHIP('tcp'))
      .hasAttribute('aria-pressed', 'true');
    assert
      .dom(selectors.TARGET_TYPE_CHIP('all'))
      .hasAttribute('aria-pressed', 'false');
    assert.dom(commonSelectors.HREF(urls.sshTarget)).doesNotExist();
    assert.dom(commonSelectors.HREF(urls.rdpTarget)).doesNotExist();
    assert.dom(commonSelectors.HREF(urls.tcpTarget)).isVisible();

    await click(selectors.TARGET_TYPE_CHIP('all'));

    assert.dom(commonSelectors.HREF(urls.sshTarget)).isVisible();
  });

  test('user can pin targets and show only the pinned ones', async function (assert) {
    setRunOptions({
      rules: {
        'color-contrast': {
          enabled: false,
        },
      },
    });
    const storage = this.owner.lookup('service:storage');
    storage.removeItem('pinned-targets');
    await visit(urls.targets);

    await click(selectors.TARGET_PINNED_CHIP);

    assert.dom(selectors.NO_RESULTS_MSG).exists();

    await click(selectors.TARGET_TYPE_CHIP('all'));
    await click(selectors.TARGET_PIN(instances.sshTarget.id));

    assert
      .dom(selectors.TARGET_PIN(instances.sshTarget.id))
      .hasAttribute('aria-pressed', 'true');

    await click(selectors.TARGET_PINNED_CHIP);

    assert.dom(selectors.TABLE_TARGETS_ROW(instances.sshTarget.id)).exists();
    assert
      .dom(selectors.TABLE_TARGETS_ROW(instances.tcpTarget.id))
      .doesNotExist();

    await click(selectors.TARGET_PIN(instances.sshTarget.id));

    assert.dom(selectors.NO_RESULTS_MSG).exists();
    storage.removeItem('pinned-targets');
  });

  test('user can filter for targets by active sessions', async function (assert) {
    setRunOptions({
      rules: {
        'color-contrast': {
          // [ember-a11y-ignore]: axe rule "color-contrast" automatically ignored on 2025-08-01
          enabled: false,
        },
      },
    });

    await visit(urls.projectScope);

    await click(commonSelectors.HREF(urls.targets));

    assert.dom(commonSelectors.HREF(urls.tcpTarget)).isVisible();
    assert.dom(commonSelectors.HREF(urls.sshTarget)).isVisible();

    await click(commonSelectors.FILTER_DROPDOWN('active-sessions'));
    await click(commonSelectors.FILTER_DROPDOWN_ITEM('yes'));
    await click(
      commonSelectors.FILTER_DROPDOWN_ITEM_APPLY_BTN('active-sessions'),
    );

    assert.dom(commonSelectors.HREF(urls.sshTarget)).isVisible();
    assert.dom(commonSelectors.HREF(urls.tcpTarget)).doesNotExist();
  });

  test('active sessions filter is hidden if user does not have permission to list sessions', async function (assert) {
    setRunOptions({
      rules: {
        'color-contrast': {
          // [ember-a11y-ignore]: axe rule "color-contrast" automatically ignored on 2025-08-01
          enabled: false,
        },
      },
    });

    instances.scopes.project.authorized_collection_actions.sessions =
      instances.scopes.project.authorized_collection_actions.sessions.filter(
        (item) => item !== 'list',
      );
    await visit(urls.projectScope);

    await click(commonSelectors.HREF(urls.targets));

    assert
      .dom(commonSelectors.FILTER_DROPDOWN('active-sessions'))
      .doesNotExist();
  });

  test('active sessions are refreshed when visiting the targets list page', async function (assert) {
    setRunOptions({
      rules: {
        'color-contrast': {
          enabled: false,
        },
      },
    });

    await visit(urls.targets);

    assert.strictEqual(
      instances.session.targetId,
      instances.sshTarget.id,
      'session is associated with correct target',
    );
    const emberDataSessionModelBefore = this.owner
      .lookup('service:store')
      .peekRecord('session', instances.session.id);
    assert.strictEqual(
      emberDataSessionModelBefore.status,
      STATUS_SESSION_ACTIVE,
      'ember data session model is active',
    );

    assert
      .dom(selectors.TABLE_TARGETS_ROW(instances.sshTarget.id))
      .exists('the target is listed in the table');
    assert
      .dom(selectors.TABLE_ACTIVE_SESSIONS(instances.sshTarget.id))
      .includesText('Active sessions', 'target shows the active session');

    await click(commonSelectors.HREF(urls.sessions));
    assert
      .dom(selectors.TABLE_SESSIONS_STATUS(instances.session.id))
      .includesText('Active');

    // simulate that the session was cancelled and reached a terminated status externally
    instances.session.status = STATUS_SESSION_TERMINATED;

    await click(commonSelectors.HREF(urls.targets));

    const emberDataSessionModelAfter = this.owner
      .lookup('service:store')
      .peekRecord('session', instances.session.id);
    assert
      .dom(selectors.TABLE_TARGETS_ROW(instances.sshTarget.id))
      .exists('the target is still listed in the table');
    assert
      .dom(selectors.TABLE_ACTIVE_SESSIONS(instances.sshTarget.id))
      .doesNotExist('the target does not have an active session');
    assert.strictEqual(
      emberDataSessionModelAfter.status,
      STATUS_SESSION_TERMINATED,
      'the session ember data model status is updated',
    );
  });

  test('user can navigate to active sessions from targets table', async function (assert) {
    setRunOptions({
      rules: {
        'color-contrast': {
          // [ember-a11y-ignore]: axe rule "color-contrast" automatically ignored on 2025-08-01
          enabled: false,
        },
      },
    });

    await visit(urls.projectScope);

    await click(commonSelectors.HREF(urls.targets));
    await click(selectors.TABLE_ACTIVE_SESSIONS(instances.sshTarget.id));

    assert.strictEqual(currentRouteName(), 'scopes.scope.sessions.index');
    assert.dom(selectors.TABLE_SESSIONS_ID(instances.session.id)).isVisible();
  });

  test('targets table is sorted by `created_time` descending by default', async function (assert) {
    setRunOptions({
      rules: {
        'color-contrast': {
          // [ember-a11y-ignore]: axe rule "color-contrast" automatically ignored on 2025-08-01
          enabled: false,
        },
      },
    });

    this.server.schema.targets.all().destroy();
    const createdTimeToNameMapping = {};
    CREATED_TIME_VALUES_ARRAY.forEach((value, index) => {
      createdTimeToNameMapping[value] = NAME_VALUES_ARRAY[index];
    });
    faker.helpers.shuffle(CREATED_TIME_VALUES_ARRAY).forEach((value) => {
      this.server.create('target', {
        name: createdTimeToNameMapping[value],
        created_time: value,
        scope: instances.scopes.project,
      });
    });
    await visit(urls.targets);

    assert
      .dom(selectors.TARGET_CARDS)
      .isVisible({ count: CREATED_TIME_VALUES_ARRAY.length });
    NAME_VALUES_ARRAY.forEach((expected, index) => {
      // nth-child index starts at 1
      assert.dom(selectors.TARGET_CARD(index + 1)).containsText(expected);
    });
  });

  test.each(
    'sorting',
    {
      'on name': {
        attribute: {
          key: 'name',
          values: NAME_VALUES_ARRAY,
        },
        expectedAscendingSort: NAME_VALUES_ARRAY,
      },
      'on type': {
        attribute: {
          key: 'type',
          values: [TYPE_TARGET_SSH, TYPE_TARGET_TCP, TYPE_TARGET_SSH],
        },
        expectedAscendingSort: ['Generic TCP', 'SSH', 'SSH'],
      },
      'on id': {
        attribute: {
          key: 'id',
          values: ID_VALUES_ARRAY,
        },
        expectedAscendingSort: ID_VALUES_ARRAY,
      },
    },

    async function (assert, input) {
      setRunOptions({
        rules: {
          'color-contrast': {
            // [ember-a11y-ignore]: axe rule "color-contrast" automatically ignored on 2025-08-04
            enabled: false,
          },
        },
      });

      this.server.schema.targets.all().destroy();
      faker.helpers.shuffle(input.attribute.values).forEach((value) => {
        this.server.create('target', {
          [input.attribute.key]: value,
          scope: instances.scopes.project,
        });
      });
      await visit(urls.targets);
      // Cards do not show the id, so it is read from the card itself.
      const assertOrder = (expected) =>
        expected.forEach((value, index) => {
          // nth-child index starts at 1
          const card = assert.dom(selectors.TARGET_CARD(index + 1));
          if (input.attribute.key === 'id') {
            card.hasAttribute('data-test-targets-table-row', value);
          } else {
            card.containsText(value);
          }
        });

      // choose the attribute to sort by, ascending first
      await select(selectors.TARGET_SORT, input.attribute.key);

      assert.true(currentURL().includes('sortDirection=asc'));
      assert.true(
        currentURL().includes(`sortAttribute=${input.attribute.key}`),
      );
      assert
        .dom(selectors.TARGET_CARDS)
        .isVisible({ count: input.attribute.values.length });
      assertOrder(input.expectedAscendingSort);

      // reverse the order
      await click(selectors.TARGET_SORT_DIRECTION);

      assert.true(currentURL().includes('sortDirection=desc'));
      assert.true(
        currentURL().includes(`sortAttribute=${input.attribute.key}`),
      );
      assertOrder(input.expectedAscendingSort.toReversed());
    },
  );

  test('user can only see RDP and TCP targets when rdp-target feature is enabled', async function (assert) {
    setRunOptions({
      rules: {
        'color-contrast': {
          // [ember-a11y-ignore]: axe rule "color-contrast" automatically ignored on 2025-08-26
          enabled: false,
        },
      },
    });

    featuresService.disable('ssh-target');

    await visit(urls.projectScope);

    await click(commonSelectors.HREF(urls.targets));

    assert.dom(commonSelectors.HREF(urls.tcpTarget)).isVisible();
    assert.dom(commonSelectors.HREF(urls.rdpTarget)).isVisible();
    assert.dom(commonSelectors.HREF(urls.sshTarget)).doesNotExist();

    assert.dom(selectors.TARGET_TYPE_CHIP('tcp')).isVisible();
    assert.dom(selectors.TARGET_TYPE_CHIP('rdp')).isVisible();
    assert.dom(selectors.TARGET_TYPE_CHIP('ssh')).doesNotExist();
  });

  test('user can only see SSH and TCP targets when ssh-target feature is enabled', async function (assert) {
    setRunOptions({
      rules: {
        'color-contrast': {
          // [ember-a11y-ignore]: axe rule "color-contrast" automatically ignored on 2025-08-26
          enabled: false,
        },
      },
    });

    featuresService.disable('rdp-target');

    await visit(urls.projectScope);

    await click(commonSelectors.HREF(urls.targets));

    assert.dom(commonSelectors.HREF(urls.tcpTarget)).isVisible();
    assert.dom(commonSelectors.HREF(urls.rdpTarget)).doesNotExist();
    assert.dom(commonSelectors.HREF(urls.sshTarget)).isVisible();

    assert.dom(selectors.TARGET_TYPE_CHIP('tcp')).isVisible();
    assert.dom(selectors.TARGET_TYPE_CHIP('rdp')).doesNotExist();
    assert.dom(selectors.TARGET_TYPE_CHIP('ssh')).isVisible();
  });

  test('Cmd or Ctrl K moves focus to the target search', async function (assert) {
    setRunOptions({
      rules: {
        'color-contrast': {
          enabled: false,
        },
      },
    });

    await visit(urls.targets);

    assert.dom(commonSelectors.SEARCH_INPUT).isNotFocused();

    await triggerKeyEvent(document.body, 'keydown', 'K', { ctrlKey: true });

    assert.dom(commonSelectors.SEARCH_INPUT).isFocused();
  });

  test('a card links to its target only with permission to read it', async function (assert) {
    setRunOptions({
      rules: {
        'color-contrast': {
          enabled: false,
        },
      },
    });
    instances.tcpTarget.update({ authorized_actions: [] });

    await visit(urls.targets);

    assert.dom(selectors.TABLE_TARGETS_ROW(instances.tcpTarget.id)).exists();
    assert.dom(commonSelectors.HREF(urls.tcpTarget)).doesNotExist();
    assert.dom(commonSelectors.HREF(urls.sshTarget)).isVisible();
  });
});
