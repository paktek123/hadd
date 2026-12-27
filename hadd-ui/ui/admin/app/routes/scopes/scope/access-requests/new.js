/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';

export default class ScopesScopeAccessRequestsNewRoute extends Route {
  // =services

  @service store;

  // =methods

  /**
   * Creates an unsaved access request and loads the targets that can be asked
   * for in the current scope.
   * @return {Promise<object>}
   */
  async model() {
    const scopeModel = this.modelFor('scopes.scope');
    const { id: scope_id } = scopeModel;
    const targets = await this.store.query('target', {
      scope_id,
      query: { filters: { scope_id: [{ equals: scope_id }] } },
    });
    const accessRequest = this.store.createRecord('access-request');
    accessRequest.scopeModel = scopeModel;
    return { accessRequest, targets };
  }

  /**
   * @param {Controller} controller
   */
  setupController(controller) {
    super.setupController(...arguments);
    controller.reset();
  }

  /**
   * Discards a request that was never saved.
   */
  deactivate() {
    const accessRequest = this.currentModel?.accessRequest;
    if (accessRequest?.isNew) accessRequest.rollbackAttributes();
  }
}
