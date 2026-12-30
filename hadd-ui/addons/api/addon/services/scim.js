/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Service, { service } from '@ember/service';
import { waitForPromise } from '@ember/test-waiters';

const toDate = (value) => (value ? new Date(value) : undefined);

/**
 * The SCIM calls of an OIDC or LDAP auth method. Nothing is kept in the data
 * store, so that a new token lives only where it is shown.
 */
export default class ScimService extends Service {
  @service store;

  async listTokens(authMethodID) {
    const response = await this.#call(authMethodID, 'list-scim-tokens', 'GET');
    return {
      baseURL: response?.base_url,
      // The date helpers of the UI take dates, not strings.
      tokens: (response?.tokens ?? []).map((token) => ({
        id: token.id,
        created_time: toDate(token.created_time),
        expiration_time: toDate(token.expiration_time),
        revoked_time: toDate(token.revoked_time),
      })),
      // The API leaves out a false value.
      requireProvisionedUsers: Boolean(response?.require_provisioned_users),
    };
  }

  createToken(authMethodID, lifetimeSeconds) {
    return this.#call(authMethodID, 'create-scim-token', 'POST', {
      lifetime_seconds: lifetimeSeconds,
    });
  }

  revokeToken(authMethodID, tokenID) {
    return this.#call(authMethodID, 'revoke-scim-token', 'POST', {
      token_id: tokenID,
    });
  }

  requireProvisionedUsers(authMethodID, required) {
    return this.#call(authMethodID, 'update-scim-source', 'POST', {
      require_provisioned_users: required,
    });
  }

  #call(authMethodID, method, verb, data) {
    const adapter = this.store.adapterFor('auth-method');
    const url = adapter.buildURL('auth-method', authMethodID);
    // waitForPromise lets the test helpers wait for the response.
    return waitForPromise(
      adapter.ajax(`${url}:${method}`, verb, data && { data }),
    );
  }
}
