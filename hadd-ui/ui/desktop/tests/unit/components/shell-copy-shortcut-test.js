/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import sinon from 'sinon';
import { copySelectionOnShortcut } from 'desktop/components/session/tabs';

const ctrlC = { ctrlKey: true, code: 'KeyC', type: 'keydown' };
const terminal = (selection) => ({ getSelection: () => selection });

module('Unit | Component | session shell copy shortcut', function (hooks) {
  hooks.beforeEach(function () {
    this.writeText = sinon.stub(navigator.clipboard, 'writeText').resolves();
  });

  hooks.afterEach(function () {
    sinon.restore();
  });

  test('Ctrl+C with a selection copies it and is held back', function (assert) {
    // A promise here would let Ctrl+C through to the shell.
    assert.true(copySelectionOnShortcut(ctrlC, terminal('hello')));
    assert.true(this.writeText.calledOnceWithExactly('hello'));
  });

  test('other keys are left to the shell', function (assert) {
    assert.expect(5);
    assert.false(copySelectionOnShortcut(ctrlC, terminal('')));
    for (const change of [
      { ctrlKey: false },
      { code: 'KeyV' },
      { type: 'keyup' },
    ]) {
      const event = { ...ctrlC, ...change };

      assert.false(copySelectionOnShortcut(event, terminal('hello')));
    }
    assert.true(this.writeText.notCalled);
  });
});
