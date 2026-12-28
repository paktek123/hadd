/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Controller from '@ember/controller';
import { service } from '@ember/service';
import { action } from '@ember/object';
import { tracked } from '@glimmer/tracking';
import { loading } from 'ember-loading';
import { notifySuccess, notifyError } from 'core/decorators/notify';

export default class ScopesScopeWorkersNewControllerLedController extends Controller {
  // =services

  @service store;

  // =attributes

  @tracked name = '';
  @tracked description = '';
  // Kept here only, never in the store
  @tracked token = null;
  // Changes each time the page is left
  visit = 0;

  // =methods

  reset() {
    this.visit += 1;
    this.name = '';
    this.description = '';
    this.token = null;
  }

  // =actions

  @action
  setValue(key, { target }) {
    this[key] = target.value;
  }

  /**
   * Creates the worker and keeps the activation token the server returns.
   * @param {Event} event
   */
  @action
  @loading
  @notifyError(({ message }) => message, { catch: true })
  @notifySuccess('notifications.add-success')
  async create(event) {
    event.preventDefault();
    const adapter = this.store.adapterFor('application');
    const data = { scope_id: 'global' };
    if (this.name) data.name = this.name;
    if (this.description) data.description = this.description;
    const { visit } = this;
    const response = await adapter.ajax(
      `${adapter.buildURL()}/workers:create:controller-led`,
      'POST',
      { data },
    );
    // The page was left while saving, so the token is not kept
    if (visit !== this.visit) return;
    this.token = response?.controller_generated_activation_token ?? null;
  }
}
