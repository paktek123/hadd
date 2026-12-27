/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';

export default class ScopesScopeRunbooksRunbookRoute extends Route {
  // =services

  @service store;

  // =methods

  /**
   * @param {object} params
   * @return {Promise<RunbookModel>}
   */
  async model({ runbook_id }) {
    return this.store.findRecord('runbook', runbook_id, { reload: true });
  }
}
