/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';

export default class ScopesScopeRunbooksNewRoute extends Route {
  // =services

  @service store;

  // =methods

  /**
   * @return {RunbookModel} an unsaved runbook in the current scope
   */
  model() {
    const record = this.store.createRecord('runbook', { interpreter: 'sh' });
    record.scopeModel = this.modelFor('scopes.scope');
    return record;
  }

  /**
   * Discards a runbook that was never saved.
   */
  deactivate() {
    if (this.currentModel?.isNew) this.currentModel.rollbackAttributes();
  }
}
