/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';

export default class ScopesScopeAuthMethodsAuthMethodScimRoute extends Route {
  // =services

  @service can;
  @service router;
  @service scim;

  // =methods

  async model() {
    const authMethod = this.modelFor('scopes.scope.auth-methods.auth-method');
    let list;

    if (this.can.can('listScimTokens auth-method', authMethod)) {
      list = await this.scim.listTokens(authMethod.id);
    }

    return { authMethod, list };
  }

  redirect({ authMethod }) {
    if (!this.can.can('manageScim auth-method', authMethod)) {
      this.router.replaceWith('scopes.scope.auth-methods.auth-method');
    }
  }

  setupController(controller, model) {
    super.setupController(...arguments);
    controller.list = model.list;
  }

  // A new token is shown once: leaving the page forgets it.
  resetController(controller, isExiting) {
    // A refresh of the page is not leaving it.
    if (isExiting) {
      controller.reset();
    }
  }
}
