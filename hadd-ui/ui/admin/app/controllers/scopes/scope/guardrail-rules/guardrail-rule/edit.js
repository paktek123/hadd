/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Controller from '@ember/controller';
import { service } from '@ember/service';
import { action } from '@ember/object';
import { loading } from 'ember-loading';
import { notifySuccess, notifyError } from 'core/decorators/notify';

export default class ScopesScopeGuardrailRulesGuardrailRuleEditController extends Controller {
  // =services

  @service router;

  // =actions

  /**
   * The server replaces the whole rule, so every value is sent.
   * @param {GuardrailRuleModel} rule
   * @param {object} values the form values
   */
  @action
  @loading
  @notifyError(({ message }) => message, { catch: true })
  @notifySuccess('notifications.save-success')
  async save(rule, values) {
    rule.setProperties(values);
    try {
      await rule.save();
    } catch (error) {
      rule.rollbackAttributes();
      throw error;
    }
    await this.router.transitionTo(
      'scopes.scope.guardrail-rules.guardrail-rule',
      rule.id,
    );
  }

  @action
  cancel() {
    this.router.transitionTo(
      'scopes.scope.guardrail-rules.guardrail-rule',
      this.model.id,
    );
  }
}
