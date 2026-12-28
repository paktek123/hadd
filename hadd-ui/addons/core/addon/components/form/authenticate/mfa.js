/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Component from '@glimmer/component';
import { tracked } from '@glimmer/tracking';
import { action } from '@ember/object';

export default class FormAuthenticateMfaComponent extends Component {
  // =properties

  @tracked code = '';
  @tracked useRecoveryCode = false;

  // =actions

  @action
  toggleRecoveryCode() {
    this.useRecoveryCode = !this.useRecoveryCode;
    this.code = '';
  }

  /**
   * Submits the challenge with a code or a recovery code, never both.
   */
  @action
  submit() {
    const value = this.code.trim();
    const key = this.useRecoveryCode ? 'recoveryCode' : 'code';
    this.code = '';
    this.args.onSubmit({ challenge: this.args.challenge, [key]: value });
  }
}
