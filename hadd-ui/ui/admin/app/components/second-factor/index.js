/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Component from '@glimmer/component';
import { tracked } from '@glimmer/tracking';
import { service } from '@ember/service';
import { action } from '@ember/object';
import { loading } from 'ember-loading';

/**
 * Sets up and removes the second factor of the signed-in password account.
 * The API does not say whether a factor is enrolled, so both are offered. The
 * secret and the recovery codes live only in this component, which is thrown
 * away on leaving the page.
 */
export default class SecondFactorComponent extends Component {
  // =services

  @service intl;
  @service flashMessages;
  @service secondFactor;

  // =attributes

  @tracked password = '';
  @tracked code = '';
  @tracked useRecoveryCode = false;
  // { secret, url } between the start of an enrolment and its confirmation.
  @tracked enrolment;
  @tracked recoveryCodes;

  get recoveryCodeText() {
    return this.recoveryCodes?.join('\n');
  }

  // =methods

  clear() {
    this.password = '';
    this.code = '';
    this.enrolment = undefined;
  }

  notifyRefusal(error) {
    // The API gives one answer for a wrong password or code and a locked
    // factor. Field errors, such as an already enrolled factor, follow the
    // first error.
    const refused = error.errors?.[0]?.isForbidden;
    const fields = error.errors
      ?.slice(1)
      .map(({ detail }) => detail)
      .join(' ');
    const message = refused
      ? this.intl.t('resources.second-factor.messages.refused')
      : fields || error.message;
    this.flashMessages.danger(message, {
      color: 'critical',
      title: this.intl.t('states.error'),
      sticky: true,
      dismiss: (flash) => flash.destroyMessage(),
    });
  }

  // =actions

  @action
  toggleRecoveryCode() {
    this.useRecoveryCode = !this.useRecoveryCode;
    this.code = '';
  }

  @action
  @loading
  async start() {
    try {
      this.enrolment = await this.secondFactor.startEnrolment(
        this.args.account.id,
        this.password,
      );
      this.code = '';
    } catch (error) {
      this.notifyRefusal(error);
    }
  }

  @action
  @loading
  async confirm() {
    try {
      this.recoveryCodes = await this.secondFactor.confirmEnrolment(
        this.args.account.id,
        this.password,
        this.code.trim(),
      );
      this.clear();
    } catch (error) {
      this.code = '';
      this.notifyRefusal(error);
    }
  }

  @action
  @loading
  async remove() {
    const value = this.code.trim();
    const proof = this.useRecoveryCode
      ? { recovery_code: value }
      : { code: value };
    try {
      await this.secondFactor.remove(
        this.args.account.id,
        this.password,
        proof,
      );
      this.clear();
      this.flashMessages.success(
        this.intl.t('resources.second-factor.messages.removed'),
        {
          color: 'success',
          title: this.intl.t('states.success'),
          dismiss: (flash) => flash.destroyMessage(),
        },
      );
    } catch (error) {
      this.code = '';
      this.notifyRefusal(error);
    }
  }

  @action
  cancel() {
    this.clear();
  }

  @action
  done() {
    this.recoveryCodes = undefined;
  }
}
