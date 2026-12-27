/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import BaseModel from './base';
import { attr } from '@ember-data/model';

export const STATE_ACCESS_REQUEST_PENDING = 'pending';
export const STATE_ACCESS_REQUEST_APPROVED = 'approved';

/**
 * A request for time-limited grants. Only the grants, justification and
 * duration are set by the requester; the server sets everything else.
 */
export default class AccessRequestModel extends BaseModel {
  // =attributes

  @attr() grants;
  @attr('string') justification;
  @attr('number') duration_seconds;
  @attr('number') version;

  @attr('string', { readOnly: true }) requester_id;
  @attr('string', { readOnly: true }) state;
  @attr('string', { readOnly: true }) decided_by;
  @attr('date', { readOnly: true }) created_time;
  @attr('date', { readOnly: true }) decided_time;
  @attr('date', { readOnly: true }) expiration_time;

  /**
   * @type {boolean}
   */
  get isPending() {
    return this.state === STATE_ACCESS_REQUEST_PENDING;
  }

  /**
   * @type {boolean}
   */
  get isApproved() {
    return this.state === STATE_ACCESS_REQUEST_APPROVED;
  }

  // =methods

  /**
   * Approves the request, optionally for less time than was asked.
   * @param {number} [durationSeconds]
   * @return {Promise}
   */
  approve(durationSeconds) {
    return this.save({
      adapterOptions: { method: 'approve', durationSeconds },
    });
  }

  /**
   * @return {Promise}
   */
  deny() {
    return this.save({ adapterOptions: { method: 'deny' } });
  }

  /**
   * @return {Promise}
   */
  cancel() {
    return this.save({ adapterOptions: { method: 'cancel' } });
  }

  /**
   * @return {Promise}
   */
  revoke() {
    return this.save({ adapterOptions: { method: 'revoke' } });
  }
}
