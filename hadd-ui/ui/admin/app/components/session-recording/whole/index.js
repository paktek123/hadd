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
  // The controller converts an rdp recording, which takes a while.
  @tracked isPreparing = false;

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
    this.save(
      new Blob([asciicast], { type: MIME_TYPE_ASCIICAST }),
      `${id}.cast`,
    );
  }

  @action
  @notifyError(({ message }) => message, { catch: true })
  async downloadRdp() {
    if (this.isPreparing) return;
    const { id } = this.args.sessionRecording;
    this.isPreparing = true;
    try {
      const archive = await this.store
        .adapterFor('session-recording')
        .getRdpArchive(id);
      this.save(archive, `${id}.zip`);
    } finally {
      this.isPreparing = false;
    }
  }

  save(blob, name) {
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = name;
    link.click();
    URL.revokeObjectURL(url);
  }
}
