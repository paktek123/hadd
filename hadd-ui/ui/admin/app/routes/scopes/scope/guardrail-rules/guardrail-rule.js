/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';

export default class ScopesScopeGuardrailRulesGuardrailRuleRoute extends Route {
  // =services

  @service store;

  // =methods

  /**
   * @param {object} params
   * @return {Promise<GuardrailRuleModel>}
   */
  async model({ guardrail_rule_id }) {
    return this.store.findRecord('guardrail-rule', guardrail_rule_id, {
      reload: true,
    });
  }
}
