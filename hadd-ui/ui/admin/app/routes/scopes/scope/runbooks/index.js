/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';

export default class ScopesScopeRunbooksIndexRoute extends Route {
  // =services

  @service store;

  // =methods

  /**
   * Loads the runbooks of the current scope. The server answers 405 when the
   * runbook API is not available and 403 when the user may not list them.
   * @return {Promise<object>}
   */
  async model() {
    const { id: scope_id } = this.modelFor('scopes.scope');
    try {
      const runbooks = await this.store.query('runbook', { scope_id });
      return { runbooks };
    } catch (error) {
      const status = Number(error?.errors?.[0]?.status);
      if (status === 405) return { isUnavailable: true };
      if (status === 403) return { isForbidden: true };
      throw error;
    }
  }
}
