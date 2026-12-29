/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Controller from '@ember/controller';
import { service } from '@ember/service';
import { action } from '@ember/object';
import { loading } from 'ember-loading';
import { confirm } from 'core/decorators/confirm';
import { notifySuccess, notifyError } from 'core/decorators/notify';

export default class ScopesScopeGuardrailRulesGuardrailRuleIndexController extends Controller {
  // =services

  @service router;

  // =actions

  /**
   * A refused delete leaves the rule as it was.
   * @param {GuardrailRuleModel} rule
   */
  @action
  @loading
  @confirm('questions.delete-confirm')
  @notifyError(({ message }) => message, { catch: true })
  @notifySuccess('notifications.delete-success')
  async delete(rule) {
    try {
      await rule.destroyRecord();
    } catch (error) {
      rule.rollbackAttributes();
      throw error;
    }
    await this.router.replaceWith('scopes.scope.guardrail-rules');
    await this.router.refresh('scopes.scope.guardrail-rules');
  }
}
