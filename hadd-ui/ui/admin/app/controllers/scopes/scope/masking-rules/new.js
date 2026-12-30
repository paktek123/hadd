/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Controller from '@ember/controller';
import { service } from '@ember/service';
import { action } from '@ember/object';
import { loading } from 'ember-loading';
import { notifySuccess, notifyError } from 'core/decorators/notify';

export default class ScopesScopeMaskingRulesNewController extends Controller {
  // =services

  @service router;

  // =actions

  /**
   * @param {MaskingRuleModel} rule
   * @param {object} values the form values
   */
  @action
  @loading
  @notifyError(({ message }) => message, { catch: true })
  @notifySuccess('notifications.save-success')
  async save(rule, values) {
    rule.setProperties(values);
    await rule.save();
    await this.router.transitionTo(
      'scopes.scope.masking-rules.masking-rule',
      rule.id,
    );
  }

  @action
  cancel() {
    this.router.transitionTo('scopes.scope.masking-rules');
  }
}
