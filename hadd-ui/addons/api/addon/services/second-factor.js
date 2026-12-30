/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Service, { service } from '@ember/service';
import { waitForPromise } from '@ember/test-waiters';

/**
 * The second factor calls of a password account. Nothing is kept in the data
 * store, so that a secret and recovery codes live only where they are shown.
 */
export default class SecondFactorService extends Service {
  @service store;

  startEnrolment(accountID, password) {
    return this.#call(accountID, 'start-mfa-enrolment', { password });
  }

  async confirmEnrolment(accountID, password, code) {
    const response = await this.#call(accountID, 'confirm-mfa-enrolment', {
      password,
      code,
    });
    return response?.recovery_codes ?? [];
  }

  // `proof` is { code } or { recovery_code }.
  remove(accountID, password, proof) {
    return this.#call(accountID, 'remove-mfa', { password, ...proof });
  }

  reset(accountID) {
    return this.#call(accountID, 'reset-mfa', {});
  }

  #call(accountID, method, data) {
    const adapter = this.store.adapterFor('account');
    const url = adapter.buildURL('account', accountID);
    // waitForPromise lets the test helpers wait for the response.
    return waitForPromise(
      adapter.ajax(`${url}:${method}`, 'POST', { data }),
    );
  }
}
