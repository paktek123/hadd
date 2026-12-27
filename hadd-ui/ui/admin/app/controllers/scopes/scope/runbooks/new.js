/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Controller from '@ember/controller';
import { service } from '@ember/service';
import { action } from '@ember/object';
import { loading } from 'ember-loading';
import { notifySuccess, notifyError } from 'core/decorators/notify';

export default class ScopesScopeRunbooksNewController extends Controller {
  // =services

  @service router;

  // =actions

  /**
   * @param {RunbookModel} runbook
   * @param {object} values the form values
   */
  @action
  @loading
  @notifyError(({ message }) => message, { catch: true })
  @notifySuccess('notifications.save-success')
  async save(runbook, values) {
    runbook.setProperties(values);
    await runbook.save();
    await this.router.transitionTo(
      'scopes.scope.runbooks.runbook',
      runbook.id,
    );
  }

  @action
  cancel() {
    this.router.transitionTo('scopes.scope.runbooks');
  }
}
