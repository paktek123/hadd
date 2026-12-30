/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Controller, { inject as controller } from '@ember/controller';
import { action } from '@ember/object';
import { service } from '@ember/service';
import { tracked } from '@glimmer/tracking';
import { loading } from 'ember-loading';
import { confirm } from 'core/decorators/confirm';
import { notifySuccess, notifyError } from 'core/decorators/notify';

const DAY = 24 * 60 * 60;

export default class ScopesScopeAuthMethodsAuthMethodScimController extends Controller {
  // =services

  @controller('scopes/scope/auth-methods/index') authMethods;

  @service scim;

  // =attributes

  // The API allows at most 365 days.
  lifetimes = [30, 90, 180, 365];

  @tracked list;
  @tracked lifetime = 90;
  @tracked isCreating = false;

  // The new token is only ever held here, until it is dismissed or the page is
  // left. It is never stored or logged.
  @tracked newToken;

  // Counts the visits, to drop a token that arrives after the page was left.
  #visit = 0;

  // Only for the auth method it was made for.
  get shownToken() {
    if (this.newToken?.authMethodID === this.model.authMethod.id) {
      return this.newToken;
    }
    return undefined;
  }

  // =methods

  reset() {
    this.#visit += 1;
    this.list = undefined;
    this.newToken = undefined;
    this.lifetime = 90;
    this.isCreating = false;
  }

  async #reload(authMethodID, visit) {
    if (!this.list) return;
    const list = await this.scim.listTokens(authMethodID);
    if (visit === this.#visit) this.list = list;
  }

  // =actions

  @action
  setLifetime({ target: { value } }) {
    this.lifetime = Number(value);
  }

  @action
  dismissToken() {
    this.newToken = undefined;
  }

  @action
  async submit(event) {
    event.preventDefault();
    if (this.isCreating) return;
    this.isCreating = true;
    try {
      await this.createToken();
    } finally {
      this.isCreating = false;
    }
  }

  @loading
  @notifyError(({ message }) => message, { catch: true })
  async createToken() {
    const { id } = this.model.authMethod;
    const visit = this.#visit;
    const created = await this.scim.createToken(id, this.lifetime * DAY);
    if (visit !== this.#visit) return;
    this.newToken = {
      authMethodID: id,
      token: created.token,
      baseURL: created.base_url,
    };
    await this.#reload(id, visit);
  }

  @action
  @loading
  @confirm('scim.questions.revoke')
  @notifyError(({ message }) => message, { catch: true })
  @notifySuccess('scim.messages.revoked')
  async revoke(token) {
    const { id } = this.model.authMethod;
    const visit = this.#visit;
    await this.scim.revokeToken(id, token.id);
    await this.#reload(id, visit);
  }

  @action
  @loading
  @confirm('scim.questions.require-provisioned')
  @notifyError(({ message }) => message, { catch: true })
  @notifySuccess('notifications.save-success')
  async requireProvisionedUsers() {
    await this.#setRequired(true);
  }

  @action
  @loading
  @confirm('scim.questions.allow-unprovisioned')
  @notifyError(({ message }) => message, { catch: true })
  @notifySuccess('notifications.save-success')
  async allowUnprovisionedUsers() {
    await this.#setRequired(false);
  }

  async #setRequired(required) {
    const { id } = this.model.authMethod;
    const visit = this.#visit;
    await this.scim.requireProvisionedUsers(id, required);
    await this.#reload(id, visit);
  }
}
