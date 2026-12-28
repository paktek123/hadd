/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: BUSL-1.1
 */

import Route from '@ember/routing/route';

export default class ScopesScopeAuthenticateMethodIndexRoute extends Route {
  /**
   * Leaving the page starts the sign-in over.
   * @param {Controller} controller
   */
  resetController(controller) {
    controller.secondFactor = null;
  }
}
