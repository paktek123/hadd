/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import { setupRenderingTest } from 'ember-qunit';
import { find, render } from '@ember/test-helpers';
import { hbs } from 'ember-cli-htmlbars';

// Keyboard users must be able to move out of the code editor (#670).
module('Integration | Modifier | code-mirror keyboard', function (hooks) {
  setupRenderingTest(hooks);

  test.each(
    'Tab is left to the browser',
    [{ readOnly: false }, { readOnly: true }],
    async function (assert, { readOnly }) {
      this.set('options', { readOnly });

      await render(hbs`<div {{code-mirror value='a' options=this.options}} />`);

      for (const shiftKey of [false, true]) {
        const event = new KeyboardEvent('keydown', {
          key: 'Tab',
          keyCode: 9,
          shiftKey,
          bubbles: true,
          cancelable: true,
        });
        find('.CodeMirror textarea').dispatchEvent(event);

        assert.false(event.defaultPrevented);
      }
    },
  );
});
