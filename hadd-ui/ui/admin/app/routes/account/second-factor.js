/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';

export default class AccountSecondFactorRoute extends Route {
  // =services

  @service store;
  @service session;

  // =methods

  /**
   * Loads the account associated with the auth token.
   * @return {Promise<AccountModel>}
   */
  model() {
    const id = this.session?.data?.authenticated?.account_id;
    return this.store.findRecord('account', id, { reload: true });
  }
}
