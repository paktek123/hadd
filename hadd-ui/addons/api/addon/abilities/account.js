/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: BUSL-1.1
 */

import ModelAbility from './model';

/**
 * Provides abilities for accounts.
 */
export default class AccountAbility extends ModelAbility {
  // =permissions

  /**
   * Only "known" account types may be read.
   * @type {boolean}
   */
  get canRead() {
    return !this.model.isUnknown && this.hasAuthorizedAction('read');
  }

  /**
   * Only "known" account types may be updated.
   * @type {boolean}
   */
  get canUpdate() {
    return !this.model.isUnknown && this.hasAuthorizedAction('update');
  }

  /**
   * Only "known" account types may be deleted.
   * @type {boolean}
   */
  get canDelete() {
    return !this.model.isUnknown && this.hasAuthorizedAction('delete');
  }

  /**
   * @type {boolean}
   */
  get canSetPassword() {
    return this.hasAuthorizedAction('set-password');
  }

  /**
   * Only password accounts have a second factor, and the API authorizes its
   * owner's calls with change-password.
   * @type {boolean}
   */
  get canManageSecondFactor() {
    return (
      this.model.type === 'password' &&
      this.hasAuthorizedAction('change-password')
    );
  }

  /**
   * @type {boolean}
   */
  get canResetSecondFactor() {
    return (
      this.model.type === 'password' && this.hasAuthorizedAction('reset-mfa')
    );
  }
}
