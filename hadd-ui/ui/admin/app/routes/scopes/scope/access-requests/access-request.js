/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';

export default class ScopesScopeAccessRequestsAccessRequestRoute extends Route {
  // =services

  @service store;

  // =methods

  /**
   * @param {object} params
   * @return {Promise<AccessRequestModel>}
   */
  async model({ access_request_id }) {
    return this.store.findRecord('access-request', access_request_id, {
      reload: true,
    });
  }

  /**
   * @param {Controller} controller
   */
  setupController(controller) {
    super.setupController(...arguments);
    controller.approveMinutes = '';
  }
}
