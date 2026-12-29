// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

import { module, test } from 'qunit';
import { setupTest } from 'admin/tests/helpers';

module('Unit | Styles | theme', function (hooks) {
  setupTest(hooks);

  let element;

  hooks.beforeEach(function () {
    element = document.createElement('div');
    element.classList.add('ember-application');
    document.body.appendChild(element);
  });

  hooks.afterEach(function () {
    element.remove();
  });

  const token = (name) =>
    getComputedStyle(element).getPropertyValue(name).trim().toLowerCase();

  test('the light theme uses the indigo tokens', function (assert) {
    element.classList.add('rose-theme-light');

    assert.strictEqual(token('--token-color-page-primary'), '#f5f6fb');
    assert.strictEqual(token('--token-color-palette-blue-200'), '#4f46e5');
    assert.strictEqual(token('--token-color-foreground-action'), '#4338ca');
  });

  test('the dark theme does not use them', function (assert) {
    element.classList.add('rose-theme-dark');

    // The accent button color is the same in both themes, so it is not checked.
    assert.notStrictEqual(token('--token-color-page-primary'), '#f5f6fb');
    assert.notStrictEqual(token('--token-color-foreground-action'), '#4338ca');
  });
});
