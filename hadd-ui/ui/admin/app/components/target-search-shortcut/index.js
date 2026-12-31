/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Component from '@glimmer/component';
import { isDestroying, registerDestructor } from '@ember/destroyable';
import { service } from '@ember/service';

// The target list has its own handler for the shortcut
const TARGET_LIST_ROUTE = 'scopes.scope.targets.index';
const FOCUS_DEADLINE_MS = 5000;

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
      // The promise is also rejected when another transition replaces this
      // one on the way to the list, so look at where the user ends up. A page
      // that refused to be left has no search to focus.
    }
    this.focusSearch(Date.now() + FOCUS_DEADLINE_MS);
  };

  /**
   * Focuses the search once the list is current and has rendered it. This also
   * runs after the focus move that follows a page change.
   * @param {number} deadline
   */
  focusSearch(deadline) {
    requestAnimationFrame(() => {
      if (isDestroying(this) || Date.now() > deadline) return;
      const search =
        this.router.currentRouteName === TARGET_LIST_ROUTE &&
        document.querySelector('[data-target-search]');
      if (search) search.focus();
      else this.focusSearch(deadline);
    });
  }
}
