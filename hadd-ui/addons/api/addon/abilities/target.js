/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: BUSL-1.1
 */

import ModelAbility from './model';

/**
 * Provides abilities for targets.
 */
export default class TargetAbility extends ModelAbility {
  // =permissions

  /**
   * @type {boolean}
   */
  get canConnect() {
    return this.hasAuthorizedAction('authorize-session');
  }

  /**
   * @type {boolean}
   */
  get canAddHostSources() {
    return this.hasAuthorizedAction('add-host-sources');
  }

  /**
   * @type {boolean}
   */
  get canRemoveHostSources() {
    return this.hasAuthorizedAction('remove-host-sources');
  }

  /**
   * @type {boolean}
   */
  get canAddBrokeredCredentialSources() {
    return (
      !this.model.isHTTP &&
      !this.model.isDatabase &&
      this.hasAuthorizedAction('add-credential-sources')
    );
  }

  /**
   * The server injects credentials into ssh, http and database sessions, not
   * into rdp ones. A database session is refused unless the target has exactly
   * one injected credential, so a second one is not offered.
   * @type {boolean}
   */
  get canAddInjectedApplicationCredentialSources() {
    const { isSSH, isHTTP, isDatabase } = this.model;
    const isFreeDatabase =
      isDatabase &&
      !this.model.injected_application_credential_source_ids?.length;
    return (
      (isSSH || isHTTP || isFreeDatabase) &&
      this.hasAuthorizedAction('add-credential-sources')
    );
  }
  /**
   * @type {boolean}
   */
  get canRemoveCredentialSources() {
    return this.hasAuthorizedAction('remove-credential-sources');
  }
}
