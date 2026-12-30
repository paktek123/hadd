/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import { visit, click, fillIn, currentURL } from '@ember/test-helpers';
import { setupApplicationTest } from 'admin/tests/helpers';
import { setRunOptions } from 'ember-a11y-testing/test-support';

module('Acceptance | masking-rules', function (hooks) {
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
    url = `/scopes/${project.id}/masking-rules`;
  });

  test('a rule can be created', async function (assert) {
    await visit(`${url}/new`);
    await fillIn('[name="detector"]', 'regex');
    await fillIn('[name="regex"]', 'key-[0-9]+');
    await fillIn('[name="target_ids"]', 'tssh_1234567890\ntssh_0987654321');
    await click('[type="submit"]');

    const [rule] = this.server.schema.maskingRules.all().models;
    assert.strictEqual(rule.detector, 'regex');
    assert.strictEqual(rule.regex, 'key-[0-9]+');
    assert.deepEqual(rule.targetIds, ['tssh_1234567890', 'tssh_0987654321']);
    assert.true(rule.enabled);
    assert.strictEqual(currentURL(), `${url}/${rule.id}`);
  });

  test('a built-in detector is sent without a pattern', async function (assert) {
    await visit(`${url}/new`);
    await fillIn('[name="detector"]', 'regex');
    await fillIn('[name="regex"]', 'key-[0-9]+');
    await fillIn('[name="detector"]', 'us_ssn');
    assert.dom('[name="regex"]').doesNotExist();
    await fillIn('[name="target_ids"]', 'tssh_1234567890');
    await click('[type="submit"]');

    const [rule] = this.server.schema.maskingRules.all().models;
    assert.strictEqual(rule.detector, 'us_ssn');
    assert.notOk(rule.regex);
  });

  test('a disabled rule is sent and shown as disabled', async function (assert) {
    const rule = this.server.create('masking-rule', {
      scope: { id: project.id, type: 'project' },
    });
    await visit(`${url}/${rule.id}/edit`);
    await click('[name="enabled"]');
    await click('[type="submit"]');

    assert.false(
      this.server.schema.maskingRules.find(rule.id).enabled,
      'false is sent',
    );
    assert.strictEqual(currentURL(), `${url}/${rule.id}`);
  });

  test('a delete names the version of the rule', async function (assert) {
    const rule = this.server.create('masking-rule', {
      scope: { id: project.id, type: 'project' },
      version: 3,
    });
    let version;
    this.server.del(
      '/masking-rules/:id',
      ({ maskingRules }, { params: { id }, queryParams }) => {
        version = queryParams.version;
        maskingRules.find(id).destroy();
        return {};
      },
    );
    await visit(`${url}/${rule.id}`);
    await click('[data-test-delete]');

    assert.strictEqual(version, '3');
  });
});
