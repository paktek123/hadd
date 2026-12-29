/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';

export default class ScopesScopeGuardrailRulesNewRoute extends Route {
  // =services

  @service store;

  // =methods

  /**
   * @return {GuardrailRuleModel} an unsaved rule in the current scope
   */
  model() {
    const record = this.store.createRecord('guardrail-rule', {
      action: 'deny',
      match_kind: 'prefix',
      enabled: true,
    });
    record.scopeModel = this.modelFor('scopes.scope');
    return record;
  }

  /**
   * Discards a rule that was never saved.
   */
  deactivate() {
    if (this.currentModel?.isNew) this.currentModel.rollbackAttributes();
  }
}
