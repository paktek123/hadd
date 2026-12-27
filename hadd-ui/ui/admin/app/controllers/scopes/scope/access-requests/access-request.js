/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Controller from '@ember/controller';
import { service } from '@ember/service';
import { action } from '@ember/object';
import { tracked } from '@glimmer/tracking';
import { loading } from 'ember-loading';
import { confirm } from 'core/decorators/confirm';
import { notifySuccess, notifyError } from 'core/decorators/notify';

export default class ScopesScopeAccessRequestsAccessRequestController extends Controller {
  // =services

  @service intl;
  @service session;

  // =attributes

  @tracked approveMinutes = '';

  /**
   * Decides which actions to offer. The server still checks every one.
   * @type {boolean}
   */
  get isRequester() {
    return (
      this.model.requester_id === this.session.data?.authenticated?.user_id
    );
  }

  // =actions

  /**
   * @param {AccessRequestModel} accessRequest
   */
  @action
  @loading
  @confirm('resources.access-request.questions.approve')
  @notifyError(({ message }) => message, { catch: true })
  @notifySuccess('notifications.save-success')
  async approve(accessRequest) {
    const minutes = Number(this.approveMinutes);
    // An entry that is not a positive number must not approve the full time.
    if (String(this.approveMinutes).trim() && !(minutes >= 1)) {
      throw new Error(
        this.intl.t('resources.access-request.messages.invalid-duration'),
      );
    }
    await accessRequest.approve(minutes ? Math.round(minutes * 60) : undefined);
  }

  /**
   * @param {AccessRequestModel} accessRequest
   */
  @action
  @loading
  @confirm('resources.access-request.questions.deny')
  @notifyError(({ message }) => message, { catch: true })
  @notifySuccess('notifications.save-success')
  async deny(accessRequest) {
    await accessRequest.deny();
  }

  /**
   * @param {AccessRequestModel} accessRequest
   */
  @action
  @loading
  @confirm('resources.access-request.questions.cancel')
  @notifyError(({ message }) => message, { catch: true })
  @notifySuccess('notifications.save-success')
  async cancel(accessRequest) {
    await accessRequest.cancel();
  }

  /**
   * @param {AccessRequestModel} accessRequest
   */
  @action
  @loading
  @confirm('resources.access-request.questions.revoke')
  @notifyError(({ message }) => message, { catch: true })
  @notifySuccess('notifications.save-success')
  async revoke(accessRequest) {
    await accessRequest.revoke();
  }
}
