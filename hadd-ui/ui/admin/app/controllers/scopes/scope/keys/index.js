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

export default class ScopesScopeKeysIndexController extends Controller {
  // =services

  @service router;
  @service store;

  // =attributes

  @tracked rewrap = false;

  // =methods

  async post(method, data) {
    const adapter = this.store.adapterFor('application');
    await adapter.ajax(`${adapter.buildURL()}/scopes:${method}`, 'POST', {
      data: { scope_id: this.scope.id, ...data },
    });
    await this.router.refresh('scopes.scope.keys');
  }

  // =actions

  @action
  toggleRewrap({ target }) {
    this.rewrap = target.checked;
  }

  @action
  @loading
  @confirm('resources.scope-key.questions.rotate')
  @notifyError(({ message }) => message, { catch: true })
  @notifySuccess('notifications.save-success')
  async rotate() {
    await this.post('rotate-keys', { rewrap: this.rewrap });
  }

  /**
   * @param {string} id of the key version
   */
  @action
  @loading
  @confirm('resources.scope-key.questions.destroy')
  @notifyError(({ message }) => message, { catch: true })
  @notifySuccess('notifications.save-success')
  async destroyVersion(id) {
    await this.post('destroy-key-version', { key_version_id: id });
  }
}
