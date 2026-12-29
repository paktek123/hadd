// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

import Component from '@glimmer/component';

const SYSTEM_THEME = 'system-default-theme';

// The values are the ones the applications' `toggleTheme` action stores.
const THEMES = [
  { label: 'light', value: 'light', icon: 'sun' },
  { label: 'dark', value: 'dark', icon: 'moon' },
  { label: 'system', value: SYSTEM_THEME, icon: 'monitor' },
];

/**
 * The visible light, dark and follow-system switcher (#670).
 *
 * @argument {string} theme - the stored theme; nothing stored means system
 * @argument {function} onChange - called with the chosen theme
 */
export default class ThemeSwitcherComponent extends Component {
  themes = THEMES;

  get current() {
    return (
      THEMES.find(({ value }) => value === this.args.theme) ??
      THEMES.find(({ value }) => value === SYSTEM_THEME)
    );
  }
}
