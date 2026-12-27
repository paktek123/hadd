/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Controller from '@ember/controller';
import { service } from '@ember/service';
import { action } from '@ember/object';
import { loading } from 'ember-loading';
import { confirm } from 'core/decorators/confirm';
import { notifySuccess, notifyError } from 'core/decorators/notify';

export default class ScopesScopeCertificateAuthorityIndexController extends Controller {
  // =services

  @service router;
  @service store;

  // =actions

  /**
   * Replaces both root certificates. Workers that trust the old ones must be
   * registered again.
   */
  @action
  @loading
  @confirm('resources.certificate-authority.questions.reinitialize')
  @notifyError(({ message }) => message, { catch: true })
  @notifySuccess('notifications.save-success')
  async reinitialize() {
    const adapter = this.store.adapterFor('application');
    await adapter.ajax(
      `${adapter.buildURL()}/workers:reinitialize-certificate-authority`,
      'POST',
      { data: { scope_id: 'global' } },
    );
    await this.router.refresh('scopes.scope.certificate-authority');
  }
}
