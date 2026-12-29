/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: BUSL-1.1
 */

import Controller from '@ember/controller';
import { service } from '@ember/service';
import { getOwner } from '@ember/application';
import { action } from '@ember/object';
import { tracked } from '@glimmer/tracking';
import { loading } from 'ember-loading';
import { notifyError } from 'core/decorators/notify';

export default class ScopesScopeAuthenticateMethodIndexController extends Controller {
  // =services

  @service session;
  @service ipc;
  @service intl;
  @service router;

  // =attributes

  // Set when the password of an account with a second factor was accepted
  @tracked secondFactor = null;

  // =methods

  /**
   * Kicks off the OIDC auth flow by opening a new window to the provider.
   * @param {string} authenticatorName
   * @param {object} options
   */
  async startOIDCAuthentication(authenticatorName, options) {
    const oidc = getOwner(this).lookup(authenticatorName);
    // TODO: delegate this call from the session service so that we don't have
    // to look up the authenticator directly
    const json = await oidc.startAuthentication(options);
    await this.openExternalOIDCFlow(json.attributes.auth_url);
  }

  /**
   * Opens the specified URL in a new tab or window.  By default this uses
   * `window.open`, but may be overridden.
   * @param {string} url
   */
  async openExternalOIDCFlow(url) {
    await this.ipc.invoke('openExternal', url);
  }

  // =actions

  @action
  cancelSecondFactor() {
    this.secondFactor = null;
  }

  /**
   * Delegates authentication to an authenticator of type matching the current
   * auth method.  If authentication fails, notifies with an alert.
   */
  @action
  @loading
  @notifyError(() => 'errors.authentication-failed.title', {
    sticky: false,
    catch: true,
  })
  async authenticate(authMethod, creds) {
    const scope = authMethod.scope;
    const authenticatorName = `authenticator:${authMethod.type}`;
    const requestCookies = false;
    switch (authMethod.type) {
      case 'password':
      case 'ldap':
        try {
          await this.session.authenticate(
            authenticatorName,
            creds,
            requestCookies,
            { scope, authMethod },
          );
          this.secondFactor = null;
          this.router.transitionTo('index');
        } catch (error) {
          if (!error?.mfaRequired) throw error;
          this.secondFactor = {
            authMethodId: authMethod.id,
            challenge: error.challenge,
          };
        }
        break;
      case 'oidc':
      case 'saml':
        // SAML is started and polled exactly as OIDC is.
        await this.startOIDCAuthentication('authenticator:oidc', {
          scope,
          authMethod,
        });
        this.router.transitionTo('scopes.scope.authenticate.method.oidc');
        break;
    }
  }
}
