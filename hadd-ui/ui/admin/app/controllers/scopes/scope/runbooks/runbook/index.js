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

export default class ScopesScopeRunbooksRunbookIndexController extends Controller {
  // =services

  @service router;

  // =actions

  /**
   * @param {RunbookModel} runbook
   */
  @action
  @loading
  @confirm('questions.delete-confirm')
  @notifyError(({ message }) => message, { catch: true })
  @notifySuccess('notifications.delete-success')
  async delete(runbook) {
    await runbook.destroyRecord();
    await this.router.replaceWith('scopes.scope.runbooks');
    await this.router.refresh('scopes.scope.runbooks');
  }
}
