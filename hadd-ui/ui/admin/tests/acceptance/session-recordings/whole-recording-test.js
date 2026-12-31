/**
 * Copyright (c) hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { module, test } from 'qunit';
import { visit, click, waitFor, waitUntil } from '@ember/test-helpers';
import { setupApplicationTest } from 'admin/tests/helpers';
import { setupSqlite } from 'api/test-support/helpers/sqlite';
import { setRunOptions } from 'ember-a11y-testing/test-support';
import sinon from 'sinon';
import * as selectors from './selectors';
import { STATE_SESSION_RECORDING_AVAILABLE } from 'api/models/session-recording';

const PLAY = '[data-test-recording-play]';
const DOWNLOAD = '[data-test-recording-download]';
const DOWNLOAD_RDP = '[data-test-recording-download-rdp]';

module('Acceptance | session-recordings | whole recording', function (hooks) {
  setupApplicationTest(hooks);
  setupSqlite(hooks);
  hooks.afterEach(() => sinon.restore());

  hooks.beforeEach(function () {
    setRunOptions({ rules: { 'color-contrast': { enabled: false } } });
    this.visitRecording = async (authorized_actions) => {
      const scope = this.server.schema.scopes.find('global');
      const target = this.server.create('target', { scope });
      const user = this.server.create('user');
      // No connection recordings, as from the hadd API.
      this.recording = this.server.create('session-recording', {
        scope,
        state: STATE_SESSION_RECORDING_AVAILABLE,
        authorized_actions,
        create_time_values: { target: target.attrs, user: user.attrs },
      });
      this.owner.lookup('service:features').enable('ssh-session-recording');
      await visit(
        `/scopes/global/session-recordings/${this.recording.id}/channels-by-connection`,
      );
    };
  });

  test('a recording can be played and downloaded', async function (assert) {
    await this.visitRecording(['read', 'download']);
    const save = sinon.stub(HTMLAnchorElement.prototype, 'click');

    await click(DOWNLOAD);
    // The download's fetch is not something click() waits for.
    await waitUntil(() => save.called);
    assert.true(save.calledOnce);
    assert.strictEqual(
      save.firstCall.thisValue.download,
      `${this.recording.id}.cast`,
    );
    save.restore();

    await click(PLAY);
    await waitFor(`${selectors.SESSION_RECORDING_PLAYER} .ap-player`);
    assert.dom(selectors.SESSION_RECORDING_PLAYER).exists();
  });

  test('an rdp recording downloads as a zip', async function (assert) {
    await this.visitRecording(['read', 'download-rdp']);
    const save = sinon.stub(HTMLAnchorElement.prototype, 'click');

    assert.dom(PLAY).doesNotExist();
    assert.dom(DOWNLOAD).doesNotExist();
    await click(DOWNLOAD_RDP);
    await waitUntil(() => save.called);
    assert.strictEqual(
      save.firstCall.thisValue.download,
      `${this.recording.id}.zip`,
    );
  });

  test('nothing is offered without the download action', async function (assert) {
    await this.visitRecording(['read']);

    assert.dom('[data-test-recording-uploaded]').exists();
    assert.dom(PLAY).doesNotExist();
    assert.dom(DOWNLOAD).doesNotExist();
    assert.dom(DOWNLOAD_RDP).doesNotExist();
  });
});
