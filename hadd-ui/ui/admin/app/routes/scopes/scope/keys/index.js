/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';

export default class ScopesScopeKeysIndexRoute extends Route {
  // =services

  @service store;

  // =methods

  setupController(controller) {
    super.setupController(...arguments);
    controller.setProperties({
      scope: this.modelFor('scopes.scope'),
      rewrap: false,
    });
  }

  /**
   * Loads the keys of the current scope and, when the user may see them, the
   * pending key version destruction jobs.
   * @return {Promise<object>}
   */
  async model() {
    const scope = this.modelFor('scopes.scope');
    const actions = scope.authorized_actions ?? [];
    if (!actions.includes('list-keys')) return { keys: [], jobs: [] };

    const adapter = this.store.adapterFor('application');
    const id = encodeURIComponent(scope.id);
    const get = async (suffix) => {
      const response = await adapter.ajax(
        `${adapter.buildURL()}/scopes/${id}:${suffix}`,
        'GET',
      );
      return response?.items ?? [];
    };

    const [keys, jobs] = await Promise.all([
      get('list-keys'),
      actions.includes('list-key-version-destruction-jobs')
        ? get('list-key-version-destruction-jobs')
        : [],
    ]);

    return {
      // Only versions older than the newest one can be destroyed.
      keys: keys.map((key) => {
        const versions = key.versions ?? [];
        const newest = Math.max(...versions.map((item) => item.version));
        return {
          ...key,
          versions: versions.map((item) => ({
            ...item,
            isNewest: item.version === newest,
          })),
        };
      }),
      jobs,
    };
  }
}
