/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';

export default class ScopesScopeAuthTokensIndexRoute extends Route {
  // =services

  @service can;
  @service store;

  // =methods

  /**
   * Loads the auth tokens of the current scope.
   * @return {Promise<AuthTokenModel[]|undefined>}
   */
  async model() {
    const scope = this.modelFor('scopes.scope');
    if (this.can.can('list model', scope, { collection: 'auth-tokens' })) {
      return this.store.query('auth-token', { scope_id: scope.id });
    }
  }
}
