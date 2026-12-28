// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

import { module, test } from 'qunit';
import { setupTest } from 'dummy/tests/helpers';
import { setupSqlite } from 'api/test-support/helpers/sqlite';

module('Unit | Test support | setupSqlite', function (hooks) {
  setupTest(hooks);

  test('no call reaches the worker after the database is deleted', async function (assert) {
    const registered = {};
    setupSqlite({
      beforeEach: (callback) => (registered.before = callback),
      afterEach: (callback) => (registered.after = callback),
    });

    await registered.before.call(this);
    const service = this.owner.lookup('service:sqlite');
    await registered.after.call(this);

    const sent = [];
    service.worker.postMessage = (message) => sent.push(message.method);
    service.fetchResource({ sql: 'SELECT 1' });
    service.insertResource('token', []);
    service.deleteResource('token');
    service.analyzeDatabase();

    assert.deepEqual(sent, []);
  });
});
