/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Controller from '@ember/controller';
import { service } from '@ember/service';
import { action } from '@ember/object';
import { loading } from 'ember-loading';
import { notifySuccess, notifyError } from 'core/decorators/notify';

export default class ScopesScopeRunbooksRunbookEditController extends Controller {
  // =services

  @service router;

  // =actions

  /**
   * The server replaces the whole definition, so every value is sent.
   * @param {RunbookModel} runbook
   * @param {object} values the form values
   */
  @action
  @loading
  @notifyError(({ message }) => message, { catch: true })
  @notifySuccess('notifications.save-success')
  async save(runbook, values) {
    runbook.setProperties(values);
    try {
      await runbook.save();
    } catch (error) {
      runbook.rollbackAttributes();
      throw error;
    }
    await this.router.transitionTo(
      'scopes.scope.runbooks.runbook',
      runbook.id,
    );
  }

  @action
  cancel() {
    this.router.transitionTo('scopes.scope.runbooks.runbook', this.model.id);
  }
}
