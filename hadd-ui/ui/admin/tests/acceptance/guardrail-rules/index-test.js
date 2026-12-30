/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import { visit, click, fillIn, currentURL } from '@ember/test-helpers';
import { setupApplicationTest } from 'admin/tests/helpers';
import { setRunOptions } from 'ember-a11y-testing/test-support';

module('Acceptance | guardrail-rules', function (hooks) {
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
    url = `/scopes/${project.id}/guardrail-rules`;
  });

  test('a rule can be created', async function (assert) {
    await visit(`${url}/new`);
    await fillIn('[name="pattern"]', 'reboot');
    await fillIn('[name="target_ids"]', 'tssh_1234567890\ntssh_0987654321');
    await click('[type="submit"]');

    const [rule] = this.server.schema.guardrailRules.all().models;
    assert.strictEqual(rule.action, 'deny');
    assert.strictEqual(rule.matchKind, 'prefix');
    assert.deepEqual(rule.targetIds, ['tssh_1234567890', 'tssh_0987654321']);
    assert.true(rule.enabled);
    assert.strictEqual(currentURL(), `${url}/${rule.id}`);
  });

  test('a disabled rule is sent and shown as disabled', async function (assert) {
    const rule = this.server.create('guardrail-rule', {
      scope: { id: project.id, type: 'project' },
    });
    await visit(`${url}/${rule.id}/edit`);
    await click('[name="enabled"]');
    await click('[type="submit"]');

    assert.false(
      this.server.schema.guardrailRules.find(rule.id).enabled,
      'false is sent',
    );
    assert.strictEqual(currentURL(), `${url}/${rule.id}`);
  });

  test('a rule can require review, and keeps it when edited', async function (assert) {
    await visit(`${url}/new`);
    await fillIn('[name="pattern"]', 'reboot');
    await fillIn('[name="target_ids"]', 'tssh_1234567890');
    await fillIn('[name="action"]', 'require_review');
    await click('[type="submit"]');

    const [{ id }] = this.server.schema.guardrailRules.all().models;
    assert.strictEqual(
      this.server.schema.guardrailRules.find(id).action,
      'require_review',
    );

    await visit(`${url}/${id}/edit`);
    assert.dom('[name="action"]').hasValue('require_review');
    await click('[type="submit"]');

    assert.strictEqual(
      this.server.schema.guardrailRules.find(id).action,
      'require_review',
    );
  });

  test('a delete names the version of the rule', async function (assert) {
    const rule = this.server.create('guardrail-rule', {
      scope: { id: project.id, type: 'project' },
      version: 3,
    });
    let version;
    this.server.del(
      '/guardrail-rules/:id',
      ({ guardrailRules }, { params: { id }, queryParams }) => {
        version = queryParams.version;
        guardrailRules.find(id).destroy();
        return {};
      },
    );
    await visit(`${url}/${rule.id}`);
    await click('[data-test-delete]');

    assert.strictEqual(version, '3');
  });
});
