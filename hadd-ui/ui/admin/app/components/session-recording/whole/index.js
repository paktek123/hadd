/**
 * Copyright (c) hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

// The hadd API downloads a session recording as a whole. It reports no
// connections or channels to play one at a time.

import Component from '@glimmer/component';
import { tracked } from '@glimmer/tracking';
import { service } from '@ember/service';
import { action } from '@ember/object';
import { notifyError } from 'core/decorators/notify';
import { MIME_TYPE_ASCIICAST } from 'api/models/channel-recording';

export default class SessionRecordingWholeComponent extends Component {
  // =services

  @service store;

  // =attributes

  // The asciicast of the recording being played, and the id of the recording.
  @tracked played;

  get asciicast() {
    return this.played?.id === this.args.sessionRecording.id
      ? this.played.asciicast
      : null;
  }

  // =methods

  async fetchAsciicast(id) {
    if (this.played?.id === id) return this.played.asciicast;
    return this.store.adapterFor('session-recording').getAsciicast(id);
  }

  // =actions

  @action
  @notifyError(({ message }) => message, { catch: true })
  async play() {
    const { id } = this.args.sessionRecording;
    const asciicast = await this.fetchAsciicast(id);
    this.played = { id, asciicast };
  }

  @action
  @notifyError(({ message }) => message, { catch: true })
  async download() {
    const { id } = this.args.sessionRecording;
    const asciicast = await this.fetchAsciicast(id);
    const url = URL.createObjectURL(
      new Blob([asciicast], { type: MIME_TYPE_ASCIICAST }),
    );
    const link = document.createElement('a');
    link.href = url;
    link.download = `${id}.cast`;
    link.click();
    URL.revokeObjectURL(url);
  }
}
