/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';

export default class ScopesScopeMaskingRulesMaskingRuleRoute extends Route {
  // =services

  @service store;

  // =methods

  /**
   * @param {object} params
   * @return {Promise<MaskingRuleModel>}
   */
  async model({ masking_rule_id }) {
    return this.store.findRecord('masking-rule', masking_rule_id, {
      reload: true,
    });
  }
}
