/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';

export default class ScopesScopeWorkersNewControllerLedRoute extends Route {
  // =services

  @service router;

  // =methods

  /**
   * Redirects when the user may not create a controller-led worker.
   */
  beforeModel() {
    const { authorized_collection_actions: actions } =
      this.modelFor('scopes.scope');
    if (!actions?.workers?.includes('create:controller-led')) {
      this.router.replaceWith('scopes.scope.workers');
    }
  }

  /**
   * The activation token is shown once, so it is dropped on the way out.
   * @param {Controller} controller
   */
  resetController(controller) {
    controller.reset();
  }
}
