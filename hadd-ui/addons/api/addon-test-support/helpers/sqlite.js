/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: BUSL-1.1
 */

import { v4 as uuidv4 } from 'uuid';

/**
 * This test helper can help set up and cleanup the database in your tests.
 *
 * ```js
 * import { setupSqlite } from 'api/test-support/helpers/sqlite';
 *
 * module('Acceptance | my test', function(hooks) {
 *  setupApplicationTest(hooks);
 *  setupSqlite(hooks);
 *
 *   // add your actual tests here
 * });
 * ```
 *
 * @param hooks
 */
export function setupSqlite(hooks) {
  const pending = new Set();

  hooks.beforeEach(async function () {
    const sqliteDb = this.owner.lookup('service:sqlite');
    await sqliteDb.setup(`test-sqlite-${uuidv4()}`);

    // Keep track of the calls in flight, so that the database is not closed
    // under them.
    pending.clear();
    for (const method of [
      'fetchResource',
      'insertResource',
      'deleteResource',
      'analyzeDatabase',
    ]) {
      const original = sqliteDb[method];
      sqliteDb[method] = function (...args) {
        const call = original.apply(this, args);
        const done = () => pending.delete(call);
        pending.add(call);
        call.then(done, done);
        return call;
      };
    }
  });

  hooks.afterEach(async function () {
    const sqliteDb = this.owner.lookup('service:sqlite');

    // The application is still running at this point and may be part way
    // through a series of queries, such as loading filter options. Wait until
    // no call is in flight and none follows.
    do {
      await Promise.allSettled([...pending]);
      await new Promise((resolve) => setTimeout(resolve, 0));
    } while (pending.size > 0);

    await sqliteDb.deleteDatabase();
  });
}

export default setupSqlite;
