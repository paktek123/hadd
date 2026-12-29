// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

import { module, test } from 'qunit';
import { setupTest } from 'admin/tests/helpers';

module('Unit | Styles | dark theme', function (hooks) {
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

  // Relative luminance and contrast ratio as WCAG 2.1 defines them.
  const luminance = (hex) => {
    const [r, g, b] = [1, 3, 5].map((start) => {
      const channel = parseInt(hex.slice(start, start + 2), 16) / 255;
      return channel <= 0.04045
        ? channel / 12.92
        : ((channel + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };

  const contrast = (first, second) => {
    const [high, low] = [luminance(first), luminance(second)].sort(
      (a, b) => b - a,
    );
    return (high + 0.05) / (low + 0.05);
  };

  test('the dark theme uses the indigo tokens', function (assert) {
    element.classList.add('rose-theme-dark');

    assert.strictEqual(token('--token-color-page-primary'), '#0f1020');
    assert.strictEqual(token('--token-color-surface-primary'), '#181a2e');
    assert.strictEqual(token('--token-color-foreground-action'), '#a5b4fc');
  });

  test('text colors meet WCAG AA on the dark backgrounds', function (assert) {
    element.classList.add('rose-theme-dark');
    const texts = [
      '--token-color-foreground-primary',
      '--token-color-foreground-faint',
      '--token-color-foreground-action',
      '--token-color-foreground-success',
    ];
    const backgrounds = [
      '--token-color-page-primary',
      '--token-color-surface-primary',
      '--token-color-surface-strong',
    ];

    assert.expect(texts.length * backgrounds.length);

    texts.forEach((text) => {
      backgrounds.forEach((background) => {
        assert.true(
          contrast(token(text), token(background)) >= 4.5,
          `${text} on ${background}`,
        );
      });
    });
  });

  test('text colors meet WCAG AA on the light backgrounds', function (assert) {
    element.classList.add('rose-theme-light');
    const texts = [
      '--token-color-foreground-primary',
      '--token-color-foreground-faint',
      '--token-color-foreground-action',
      '--token-color-foreground-success',
    ];
    const backgrounds = [
      '--token-color-page-primary',
      '--token-color-surface-primary',
      '--token-color-surface-strong',
      '--token-color-surface-interactive-active',
    ];

    assert.expect(texts.length * backgrounds.length);

    texts.forEach((text) => {
      backgrounds.forEach((background) => {
        assert.true(
          contrast(token(text), token(background)) >= 4.5,
          `${text} on ${background}`,
        );
      });
    });
  });

  test('the light theme does not use them', function (assert) {
    element.classList.add('rose-theme-light');

    assert.notStrictEqual(token('--token-color-page-primary'), '#0f1020');
    assert.notStrictEqual(token('--token-color-foreground-action'), '#a5b4fc');
  });
});
