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

  // Authorizes a session on a target and returns only its id. The answer also
  // holds the session's authorization token, which must not be kept: nothing
  // but the id leaves this method.
  async authorizeSession(target_id) {
    const base = this.store.adapterFor('application').buildURL('target');
    const url = `${base}/${encodeURIComponent(target_id)}:authorize-session`;
    const response = await this.#call(url, 'POST', {});
    return response?.session_id;
  }

  // Asks for a run of a runbook over a session of the signed-in user.
  async request(runbook_id, session_id, parameters, ttl_seconds) {
    const base = this.store.adapterFor('application').buildURL('runbook');
    const url = `${base}/${encodeURIComponent(runbook_id)}:execute`;
    const data = { session_id, parameters, ttl_seconds };
    const response = await this.#call(url, 'POST', data);
    return response?.run_id;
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
