/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import visibleText from 'admin/utils/visible-text';

module('Unit | Utility | visible-text', function () {
  test('writes out everything but printable ASCII and line feeds', function (assert) {
    assert.strictEqual(
      visibleText('ls -l \\t\n\u001b[2J\u202ex\r'),
      'ls -l \\t\n\\u{1b}[2J\\u{202e}x\\u{d}',
    );
    assert.strictEqual(visibleText(undefined), '');
  });
});
