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

export default class ScopesScopeAuthTokensIndexController extends Controller {
  // =services

  @service router;
  @service session;

  // =attributes

  /**
   * The id of the token this browser is signed in with.
   * @type {string}
   */
  get currentTokenId() {
    return this.session.data?.authenticated?.id;
  }

  // =actions

  /**
   * @param {AuthTokenModel} authToken
   */
  @action
  @loading
  @confirm('resources.auth-token.questions.revoke')
  @notifyError(({ message }) => message, { catch: true })
  @notifySuccess('notifications.delete-success')
  async revoke(authToken) {
    await authToken.destroyRecord();
    await this.router.refresh('scopes.scope.auth-tokens');
  }
}
