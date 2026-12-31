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

export default class ScopesScopeAccessRequestsNewController extends Controller {
  // =services

  @service router;

  // =attributes

  // The target to preselect, when the request starts from a target card
  queryParams = ['target'];
  @tracked target = null;

  @tracked targetIds = [];
  @tracked durationMinutes = '60';
  @tracked justification = '';

  /**
   * @type {boolean}
   */
  get cannotSubmit() {
    return (
      !this.targetIds.length ||
      !this.justification.trim() ||
      !(Number(this.durationMinutes) >= 1)
    );
  }

  // =methods

  reset() {
    this.targetIds = [];
    this.durationMinutes = '60';
    this.justification = '';
  }

  // =actions

  @action
  toggleTarget(id) {
    this.targetIds = this.targetIds.includes(id)
      ? this.targetIds.filter((targetId) => targetId !== id)
      : [...this.targetIds, id];
  }

  /**
   * Submits the request. The only grant the server accepts is
   * `authorize-session` on a target.
   * @param {AccessRequestModel} accessRequest
   * @param {Event} event
   */
  @action
  @loading
  @notifyError(({ message }) => message, { catch: true })
  @notifySuccess('notifications.save-success')
  async create(accessRequest, event) {
    event.preventDefault();
    accessRequest.grants = this.targetIds.map(
      (id) => `ids=${id};type=target;actions=authorize-session`,
    );
    accessRequest.justification = this.justification;
    accessRequest.duration_seconds = Math.round(
      Number(this.durationMinutes) * 60,
    );
    await accessRequest.save();
    await this.router.transitionTo(
      'scopes.scope.access-requests.access-request',
      accessRequest.id,
    );
  }

  @action
  cancel() {
    this.router.transitionTo('scopes.scope.access-requests');
  }
}
