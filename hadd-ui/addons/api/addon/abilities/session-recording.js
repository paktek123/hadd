/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: BUSL-1.1
 */

import ModelAbility from './model';

/**
 * Provides abilities for session recordings.
 */
export default class SessionRecordingAbility extends ModelAbility {
  // =services

  // =permissions

  /**
   * Only "known" session recording types may be read.
   * @type {boolean}
   */
  get canRead() {
    return !this.model.isUnknown && super.canRead;
  }

  /**
   * Only "known" session recording types may be deleted.
   * @type {boolean}
   */
  get canDelete() {
    return !this.model.isUnknown && super.canDelete && this.model.isAvailable;
  }

  get canDownload() {
    return this.hasAuthorizedAction('download');
  }

  /**
   * The recording of an rdp target has its own download action.
   * @type {boolean}
   */
  get canDownloadRdp() {
    return this.hasAuthorizedAction('download-rdp');
  }

  /* Permission that checks whether a policy can be reapplied to a session recording
   * @type {boolean}
   */
  get canReapplyStoragePolicy() {
    return this.hasAuthorizedAction('reapply-storage-policy');
  }
}
