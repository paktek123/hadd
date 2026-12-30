/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: BUSL-1.1
 */

import AuthMethodAbility from 'api/abilities/auth-method';
import { service } from '@ember/service';

export default class OverrideAuthMethodAbility extends AuthMethodAbility {
  //service
  @service features;

  /**
   * These override abilities are temporary and just part of Phase 1
   * of LDAP auth method implementation.
   */

  get canRead() {
    return this.features.isEnabled('ldap-auth-methods') || !this.model.isLDAP
      ? super.canRead
      : false;
  }

  // SCIM provisions OIDC and LDAP auth methods only. A grant has to name each
  // of these actions, so most users have none of them.
  get canListScimTokens() {
    return this.#hasScimAction('list-scim-tokens');
  }

  get canCreateScimToken() {
    return this.#hasScimAction('create-scim-token');
  }

  get canRevokeScimToken() {
    return this.#hasScimAction('revoke-scim-token');
  }

  get canUpdateScimSource() {
    return this.#hasScimAction('update-scim-source');
  }

  get canManageScim() {
    return (
      this.canListScimTokens ||
      this.canCreateScimToken ||
      this.canUpdateScimSource
    );
  }

  #hasScimAction(action) {
    return (
      (this.model.isOIDC || this.model.isLDAP) &&
      this.hasAuthorizedAction(action)
    );
  }

  get canMakePrimary() {
    return this.features.isEnabled('ldap-auth-methods') || !this.model.isLDAP;
  }
}
