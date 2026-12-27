/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import ApplicationSerializer from './application';

export default class AccessRequestSerializer extends ApplicationSerializer {
  // =methods

  /**
   * The approve, deny, cancel and revoke actions send only the version, and
   * approve may also send a shorter duration.
   * @override
   * @param {Snapshot} snapshot
   * @return {object}
   */
  serialize(snapshot) {
    const { method, durationSeconds } = snapshot?.adapterOptions ?? {};
    if (!method) return super.serialize(...arguments);

    const payload = { version: snapshot.attr('version') };
    if (method === 'approve' && durationSeconds) {
      payload.duration_seconds = durationSeconds;
    }
    return payload;
  }
}
