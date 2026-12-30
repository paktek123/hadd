/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: BUSL-1.1
 */

import Component from '@glimmer/component';
import { action } from '@ember/object';

export default class FormEnableSessionRecordingIndexComponent extends Component {
  //actions
  /**
   * toggle to enable session recording for the target
   */
  @action
  toggleSessionRecording() {
    this.args.model.enable_session_recording =
      !this.args.model.enable_session_recording;
    // Only a target that records sessions can require a moderator
    if (!this.args.model.enable_session_recording) {
      this.args.model.require_moderator = false;
    }
  }

  /**
   * toggle whether a session of the target needs an attached moderator
   */
  @action
  toggleRequireModerator({ target: { checked } }) {
    this.args.model.require_moderator = checked;
  }

  @action
  selectStorageBucket({ target: { value: selectedStorageBucketID } }) {
    this.args.model.storage_bucket_id = selectedStorageBucketID;
  }
}
