/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Service, { service } from '@ember/service';
import { tracked } from '@glimmer/tracking';

const KEY = 'pinned-targets';

/**
 * The targets a user pinned in this browser. Only target ids are stored, and
 * storage that cannot be read or written never breaks the page.
 */
export default class PinnedTargetsService extends Service {
  @service storage;

  @tracked changed;

  get ids() {
    if (this.changed) return this.changed;
    try {
      const stored = this.storage.getItem(KEY);
      return Array.isArray(stored)
        ? stored.filter((id) => typeof id === 'string')
        : [];
    } catch {
      return [];
    }
  }

  /**
   * Pins the target, or unpins it if it is pinned.
   * @param {string} id
   */
  toggle(id) {
    const ids = this.ids.includes(id)
      ? this.ids.filter((pinned) => pinned !== id)
      : [...this.ids, id];
    this.changed = ids;
    try {
      this.storage.setItem(KEY, ids);
    } catch {
      // The pin lasts until the page is reloaded.
    }
  }
}
