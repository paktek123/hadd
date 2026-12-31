/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Component from '@glimmer/component';
import { registerDestructor } from '@ember/destroyable';
import { schedule } from '@ember/runloop';
import { service } from '@ember/service';

// The target list has its own handler for the shortcut
const TARGET_LIST_ROUTE = 'scopes.scope.targets.index';

/**
 * Opens the target search of a project with Cmd+K or Ctrl+K from its other
 * pages (#670). Renders nothing.
 */
export default class TargetSearchShortcutComponent extends Component {
  // =services

  @service router;

  constructor() {
    super(...arguments);
    document.addEventListener('keydown', this.openSearch);
    registerDestructor(this, () =>
      document.removeEventListener('keydown', this.openSearch),
    );
  }

  // =methods

  openSearch = async (event) => {
    const { metaKey, ctrlKey, altKey, shiftKey, key, target } = event;
    if (!(metaKey || ctrlKey) || altKey || shiftKey) return;
    if (key.toLowerCase() !== 'k') return;
    if (this.router.currentRouteName === TARGET_LIST_ROUTE) return;
    // Ctrl+K edits text in a field, and leaving would lose what was typed
    if (target.closest?.('input, textarea, select, [contenteditable]')) return;
    if (document.querySelector('dialog[open]')) return;
    event.preventDefault();
    try {
      await this.router.transitionTo('scopes.scope.targets');
    } catch {
      // The page being left refused, for example to keep unsaved changes
      return;
    }
    schedule('afterRender', () =>
      document.querySelector('[data-target-search]')?.focus(),
    );
  };
}
