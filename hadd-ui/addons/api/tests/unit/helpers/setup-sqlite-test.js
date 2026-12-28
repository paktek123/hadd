// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

import { module, test } from 'qunit';
import { setupTest } from 'dummy/tests/helpers';
import { setupSqlite } from 'api/test-support/helpers/sqlite';

module('Unit | Test support | setupSqlite', function (hooks) {
  setupTest(hooks);

  test('the database is deleted only after queries in flight have finished', async function (assert) {
    const registered = {};
    setupSqlite({
      beforeEach: (callback) => (registered.before = callback),
      afterEach: (callback) => (registered.after = callback),
    });

    await registered.before.call(this);
    const service = this.owner.lookup('service:sqlite');
    const post = service.worker.postMessage.bind(service.worker);
    const sent = [];
    service.worker.postMessage = (message) => {
      sent.push(message.method);
      return post(message);
    };

    // A second query that starts only once the first has returned.
    service
      .fetchResource({ sql: 'SELECT 1' })
      .then(() => service.fetchResource({ sql: 'SELECT 2' }));
    await registered.after.call(this);

    assert.deepEqual(sent, [
      'fetchResource',
      'fetchResource',
      'deleteDatabase',
    ]);
  });
});
