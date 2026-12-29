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
import {
  TYPE_AUTH_METHOD_PASSWORD,
  TYPE_AUTH_METHOD_OIDC,
  TYPE_AUTH_METHOD_LDAP,
  TYPE_AUTH_METHOD_SAML,
} from 'api/models/auth-method';

export default class ScopesScopeAuthenticateMethodIndexController extends Controller {
  // =services

  @service session;
  @service windowManager;
  @service router;

  // =attributes

  // Set when the password of an account with a second factor was accepted
  @tracked secondFactor = null;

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
      case TYPE_AUTH_METHOD_PASSWORD:
      case TYPE_AUTH_METHOD_LDAP:
        try {
          await this.session.authenticate(
            authenticatorName,
            creds,
            requestCookies,
            { scope, authMethod },
          );
          this.secondFactor = null;
        } catch (error) {
          if (!error?.mfaRequired) throw error;
          this.secondFactor = {
            authMethodId: authMethod.id,
            challenge: error.challenge,
          };
        }
        break;
      case TYPE_AUTH_METHOD_OIDC:
      case TYPE_AUTH_METHOD_SAML:
        // SAML is started and polled exactly as OIDC is.
        await this.startOIDCAuthentication('authenticator:oidc', {
          scope,
          authMethod,
        });
        this.router.transitionTo('scopes.scope.authenticate.method.oidc');
        break;
    }
  }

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
    await this.windowManager.open(json.attributes.auth_url);
  }
}
