/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: BUSL-1.1
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';
import { hash, all } from 'rsvp';
import { TYPE_AUTH_METHOD_SAML } from 'api/models/auth-method';

// The API refuses to read an account with this prefix.
const SAML_ACCOUNT_ID_PREFIX = 'acctsaml_';

export default class ScopesScopeUsersUserAccountsRoute extends Route {
  // =services

  @service store;

  // =methods

  /**
   * Returns users associated with this user.
   * @return {Promise{user: UserModel, accounts: Promise{[AccountModel]}}}
   */
  model() {
    const { id: scopeID } = this.modelFor('scopes.scope');
    const user = this.modelFor('scopes.scope.users.user');
    return hash({
      user,
      accounts: all(
        user.account_ids.map((id) =>
          id.startsWith(SAML_ACCOUNT_ID_PREFIX)
            ? this.unreadableSAMLAccount(id)
            : this.store.findRecord('account', id, {
                adapterOptions: { scopeID },
              }),
        ),
      ),
    });
  }

  /**
   * A record holding only what is known of a SAML account, so that it is
   * listed with the others and can be removed from the user.
   * @param {string} id
   * @return {AccountModel}
   */
  unreadableSAMLAccount(id) {
    return this.store.push({
      data: {
        id,
        type: 'account',
        attributes: { type: TYPE_AUTH_METHOD_SAML, authorized_actions: [] },
      },
    });
  }
}
