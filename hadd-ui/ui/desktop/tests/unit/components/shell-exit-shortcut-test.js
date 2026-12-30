/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import { leaveShellOnShortcut } from 'desktop/components/session/tabs';

const press = (init) =>
  new KeyboardEvent('keydown', { cancelable: true, ...init });

module('Unit | Component | session shell exit shortcut', function () {
  test('Ctrl+Shift+Tab is taken from the shell', function (assert) {
    const event = press({ key: 'Tab', ctrlKey: true, shiftKey: true });

    assert.true(leaveShellOnShortcut(event));
    assert.true(event.defaultPrevented);
  });

  test('the keys a shell uses are left to it', function (assert) {
    assert.expect(8);
    for (const init of [
      { key: 'Tab' },
      { key: 'Tab', shiftKey: true },
      { key: 'Tab', ctrlKey: true },
      { key: 'c', ctrlKey: true, shiftKey: true },
    ]) {
      const event = press(init);

      assert.false(leaveShellOnShortcut(event));
      assert.false(event.defaultPrevented);
    }
  });
});
