/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Service, { service } from '@ember/service';
import { waitForPromise } from '@ember/test-waiters';

/**
 * The guardrail command review calls. Nothing is kept in the data store, so
 * that a command lives only where it is shown.
 */
export default class GuardrailReviewsService extends Service {
  @service store;

  // The pending reviews of a project, without their commands.
  async list(scope_id) {
    const response = await this.#call(this.#url(), 'GET', { scope_id });
    return response?.items ?? [];
  }

  // One review with its command. The controller audits the view.
  read(id) {
    return this.#call(this.#url(id), 'GET');
  }

  // runEvenIfBlocked also covers the command if the AI analyzer rates it block
  // when it is run again. Only reviews of analyzer rules take it.
  approve(id, { runEvenIfBlocked = false } = {}) {
    return this.#call(
      `${this.#url(id)}:approve`,
      'POST',
      runEvenIfBlocked ? { run_even_if_blocked: true } : {},
    );
  }

  deny(id) {
    return this.#call(`${this.#url(id)}:deny`, 'POST', {});
  }

  #url(id) {
    return this.store
      .adapterFor('application')
      .buildURL('guardrail-review', id);
  }

  #call(url, verb, data) {
    const adapter = this.store.adapterFor('application');
    // waitForPromise lets the test helpers wait for the response.
    return waitForPromise(adapter.ajax(url, verb, data && { data }));
  }
}
