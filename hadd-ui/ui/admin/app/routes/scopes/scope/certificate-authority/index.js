/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';

export default class ScopesScopeCertificateAuthorityIndexRoute extends Route {
  // =services

  @service router;
  @service store;

  // =methods

  /**
   * The worker certificate authority belongs to the global scope.
   */
  beforeModel() {
    if (!this.modelFor('scopes.scope').isGlobal) {
      this.router.replaceWith('scopes.scope');
    }
  }

  /**
   * Loads the root certificates used for worker authentication.
   * @return {Promise<object>}
   */
  async model() {
    const adapter = this.store.adapterFor('application');
    const { authorized_collection_actions: actions } =
      this.modelFor('scopes.scope');
    const canReinitialize = Boolean(
      actions?.workers?.includes('reinitialize-certificate-authority'),
    );
    try {
      const response = await adapter.ajax(
        `${adapter.buildURL()}/workers:read-certificate-authority`,
        'GET',
        { data: { scope_id: 'global' } },
      );
      return { certs: response?.certs ?? [], canReinitialize };
    } catch (error) {
      if (Number(error?.errors?.[0]?.status) === 403) {
        return { isForbidden: true };
      }
      throw error;
    }
  }
}
