/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import { setupTest } from 'admin/tests/helpers';

module('Unit | Service | pinned-targets', function (hooks) {
  setupTest(hooks);

  hooks.beforeEach(function () {
    this.storage = this.owner.lookup('service:storage');
    this.storage.removeItem('pinned-targets');
  });

  hooks.afterEach(function () {
    this.storage.removeItem('pinned-targets');
  });

  test('it pins and unpins targets and stores the ids', function (assert) {
    const service = this.owner.lookup('service:pinned-targets');

    service.toggle('ttcp_1');
    service.toggle('ttcp_2');
    service.toggle('ttcp_1');

    assert.deepEqual(service.ids, ['ttcp_2']);
    assert.deepEqual(this.storage.getItem('pinned-targets'), ['ttcp_2']);
  });

  test('it ignores stored values that are not a list of ids', function (assert) {
    this.storage.setItem('pinned-targets', { id: 'ttcp_1' });

    assert.deepEqual(this.owner.lookup('service:pinned-targets').ids, []);
  });
});
