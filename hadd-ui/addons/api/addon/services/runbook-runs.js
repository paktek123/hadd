/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Service, { service } from '@ember/service';
import { waitForPromise } from '@ember/test-waiters';

/**
 * The runbook run calls. Nothing is kept in the data store, so that parameter
 * values live only where they are shown.
 */
export default class RunbookRunsService extends Service {
  @service store;

  // The runs of a project, without their parameter values.
  async list(scope_id) {
    const response = await this.#call(this.#url(), 'GET', { scope_id });
    return response?.items ?? [];
  }

  // One run with its values. The controller shows them once to each user.
  read(id) {
    return this.#call(`${this.#url(id)}:read`, 'POST', {});
  }

  decide(id, approve) {
    return this.#call(`${this.#url(id)}:approve`, 'POST', { approve });
  }

  #url(id) {
    const base = this.store.adapterFor('application').buildURL('runbook');
    return id ? `${base}/runs/${encodeURIComponent(id)}` : `${base}/runs`;
  }

  #call(url, verb, data) {
    const adapter = this.store.adapterFor('application');
    // waitForPromise lets the test helpers wait for the response.
    return waitForPromise(adapter.ajax(url, verb, data && { data }));
  }
}
