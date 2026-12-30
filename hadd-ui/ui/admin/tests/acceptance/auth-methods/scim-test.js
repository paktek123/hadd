/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import { visit, click, currentURL, select } from '@ember/test-helpers';
import { setupApplicationTest } from 'admin/tests/helpers';
import { setupSqlite } from 'api/test-support/helpers/sqlite';
import { TYPE_AUTH_METHOD_OIDC } from 'api/models/auth-method';

const ALL = [
  'list-scim-tokens',
  'create-scim-token',
  'revoke-scim-token',
  'update-scim-source',
];
const TOKEN = 'hscim_test-token-value';

module('Acceptance | auth-methods | scim', function (hooks) {
  setupApplicationTest(hooks);
  setupSqlite(hooks);

  let tokens, required, requests, urls, authMethod;

  hooks.beforeEach(function () {
    const scope = this.server.create('scope', {
      type: 'org',
      scope: { id: 'global', type: 'global' },
    });
    authMethod = this.server.create('auth-method', {
      scope,
      type: TYPE_AUTH_METHOD_OIDC,
    });
    authMethod.update({
      authorized_actions: ['read', 'no-op', ...ALL],
    });
    const base = `/scopes/${scope.id}/auth-methods/${authMethod.id}`;
    urls = { authMethod: base, scim: `${base}/scim` };

    tokens = [];
    required = false;
    requests = [];
    this.server.get(
      '/auth-methods/:id',
      function ({ authMethods }, { params: { id } }) {
        if (id.endsWith(':list-scim-tokens')) {
          return {
            base_url: 'https://hadd.example.com/scim/v2/scims_1',
            tokens,
            require_provisioned_users: required,
          };
        }
        return authMethods.find(id);
      },
    );
    this.server.post('/auth-methods/:id', (_, request) => {
      const [, verb] = request.params.id.split(':');
      const body = JSON.parse(request.requestBody);
      requests.push({ verb, body });
      if (verb === 'create-scim-token') {
        required = true;
        tokens = [
          {
            id: 'scimt_1',
            created_time: '2026-01-01T00:00:00Z',
            expiration_time: '2099-01-01T00:00:00Z',
          },
        ];
        return {
          token_id: 'scimt_1',
          token: TOKEN,
          base_url: 'https://hadd.example.com/scim/v2/scims_1',
        };
      }
      if (verb === 'revoke-scim-token') {
        tokens = [{ ...tokens[0], revoked_time: '2026-01-02T00:00:00Z' }];
      }
      if (verb === 'update-scim-source') {
        required = body.require_provisioned_users;
      }
      return {};
    });
  });

  test('a new token is shown once', async function (assert) {
    await visit(urls.scim);
    await select('[data-test-scim-lifetime]', '30');
    await click('[data-test-scim-create]');

    assert.deepEqual(requests, [
      { verb: 'create-scim-token', body: { lifetime_seconds: 2592000 } },
    ]);
    assert.dom('[data-test-scim-new-token]').includesText(TOKEN);
    assert.dom('[data-test-scim-token="scimt_1"]').exists();

    await visit(urls.authMethod);
    await visit(urls.scim);

    assert.dom('[data-test-scim-new-token]').doesNotExist();
    assert.dom().doesNotIncludeText(TOKEN);
  });

  test('revoking and allowing other users', async function (assert) {
    await visit(urls.scim);
    await click('[data-test-scim-create]');
    await click('[data-test-scim-revoke="scimt_1"]');

    assert.dom('[data-test-scim-revoke="scimt_1"]').doesNotExist();

    await click('[data-test-scim-allow-unprovisioned]');

    assert.deepEqual(requests.slice(1), [
      { verb: 'revoke-scim-token', body: { token_id: 'scimt_1' } },
      {
        verb: 'update-scim-source',
        body: { require_provisioned_users: false },
      },
    ]);
    assert.dom('[data-test-scim-require-provisioned]').exists();
  });

  test('nothing is offered without the grants', async function (assert) {
    authMethod.update({ authorized_actions: ['read', 'no-op'] });

    await visit(urls.scim);

    assert.strictEqual(currentURL(), urls.authMethod);
    assert.dom(`[href="${urls.scim}"]`).doesNotExist();
  });
});
