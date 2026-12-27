/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';

export default class ScopesScopeAccessRequestsIndexRoute extends Route {
  // =services

  @service store;

  // =methods

  /**
   * Loads the access requests of the current scope. The server decides which
   * ones the user may see. It answers 405 when access requests are not enabled
   * and 403 when the user has no grant to list them.
   * @return {Promise<object>}
   */
  async model() {
    const { id: scope_id } = this.modelFor('scopes.scope');
    try {
      const accessRequests = await this.store.query('access-request', {
        scope_id,
      });
      return { accessRequests };
    } catch (error) {
      const status = Number(error?.errors?.[0]?.status);
      if (status === 405) return { isDisabled: true };
      if (status === 403) return { isForbidden: true };
      throw error;
    }
  }
}
