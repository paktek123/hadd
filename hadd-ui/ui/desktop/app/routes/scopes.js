/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: BUSL-1.1
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';
import { TrackedArray } from 'tracked-built-ins';

export default class ScopesRoute extends Route {
  // =services

  @service store;

  // =methods

  async beforeModel() {
    this.isPaginationSupported = false;
    const adapter = this.store.adapterFor('application');
    const scopeSchema = this.store.modelFor('scope');

    try {
      const scopesCheck = await adapter.query(this.store, scopeSchema, {
        page_size: 1,
      });
      // we use the response_type to determine if pagination is supported
      // and this will still pass even if there are no scopes returned
      if (scopesCheck.response_type) {
        this.isPaginationSupported = true;
      }
    } catch (e) {
      // no op
    }
  }

  /**
   * Attempt to load all scopes from the API.  This is allowed
   * to fail, since in some cases the user may not have permission to read a
   * scope directly, but may have permission to read resources under it.
   * If scopes fails to load, we still proceed using an empty array.
   * @param {object} params
   * @param {string} params.scope_id
   * @return {Promise{[ScopeModel]}}
   */
  async model() {
    // NOTE:  In the absence of a `scope_id` query parameter, this endpoint is
    // expected to default to the global scope, thus returning org scopes.
    return this.store.query('scope', {}).catch(() => new TrackedArray([]));
  }

  /**
   * Adds `isPaginationSupported` to the controller.
   * @param {Controller} controller
   */
  setupController(controller) {
    super.setupController(...arguments);

    controller.set('isPaginationSupported', this.isPaginationSupported);
  }
}
