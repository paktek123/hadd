/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Component from '@glimmer/component';
import { service } from '@ember/service';
import { action } from '@ember/object';
import { confirm } from 'core/decorators/confirm';
import { notifySuccess, notifyError } from 'core/decorators/notify';

export default class AccountActionsComponent extends Component {
  // =services

  @service secondFactor;

  // =actions

  @action
  @confirm('resources.second-factor.questions.reset')
  @notifyError(({ message }) => message, { catch: true })
  @notifySuccess('resources.second-factor.messages.reset')
  async resetSecondFactor() {
    await this.secondFactor.reset(this.args.model.id);
  }
}
