/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';

export default class ScopesScopeBillingIndexRoute extends Route {
  // =services

  @service router;
  @service store;

  // =attributes

  queryParams = {
    start: {
      refreshModel: true,
      replace: true,
    },
    end: {
      refreshModel: true,
      replace: true,
    },
  };

  // =methods

  /**
   * Billing exists only for the global scope.
   */
  beforeModel() {
    if (!this.modelFor('scopes.scope').isGlobal) {
      this.router.replaceWith('scopes.scope');
    }
  }

  /**
   * Loads the monthly active users. The months are `YYYY-MM`; without them the
   * server returns the current and previous month.
   * @param {object} params
   * @return {Promise<object>}
   */
  async model({ start, end }) {
    const adapter = this.store.adapterFor('application');
    const data = {};
    if (start) data.start_time = start;
    if (end) data.end_time = end;
    try {
      const response = await adapter.ajax(
        `${adapter.buildURL()}/billing:monthly-active-users`,
        'GET',
        { data },
      );
      const months = (response?.items ?? []).map((item) => ({
        month: String(item.start_time).slice(0, 7),
        count: item.count ?? 0,
      }));
      return { months };
    } catch (error) {
      const status = Number(error?.errors?.[0]?.status);
      if (status === 403) return { isForbidden: true };
      // The adapter reports a 400 as an invalid error without a status list
      if (error?.errors?.[0]?.isInvalid) return { error: error.message };
      throw error;
    }
  }
}
