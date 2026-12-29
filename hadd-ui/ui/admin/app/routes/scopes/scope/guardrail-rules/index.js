/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';

export default class ScopesScopeGuardrailRulesIndexRoute extends Route {
  // =services

  @service store;

  // =methods

  /**
   * Loads the rules of the current scope. The server answers 405 when the
   * guardrail rule API is not available and 403 when the user may not list
   * them.
   * @return {Promise<object>}
   */
  async model() {
    const { id: scope_id } = this.modelFor('scopes.scope');
    try {
      const rules = await this.store.query('guardrail-rule', { scope_id });
      return { rules };
    } catch (error) {
      const status = Number(error?.errors?.[0]?.status);
      if (status === 405) return { isUnavailable: true };
      if (status === 403) return { isForbidden: true };
      throw error;
    }
  }
}
