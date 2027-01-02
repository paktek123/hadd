// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

import { module, test } from 'qunit';
import {
  click,
  currentURL,
  settled,
  visit,
  waitFor,
  waitUntil,
} from '@ember/test-helpers';
import { setupApplicationTest } from 'admin/tests/helpers';
import { setupSqlite } from 'api/test-support/helpers/sqlite';
import { authenticateSession } from 'ember-simple-auth/test-support';
import { TYPE_TARGET_SSH } from 'api/models/target';
import { Response } from 'miragejs';
import sinon from 'sinon';

const STATE = (name) => `[data-test-session-live-state="${name}"]`;
const TERMINAL = '[data-test-session-live-terminal]';

class FakeSocket {
  static all = [];
  sent = [];
  closed = false;
  constructor(url, protocol) {
    this.url = url;
    this.protocol = protocol;
    FakeSocket.all.push(this);
  }
  send(message) {
    this.sent.push(message);
  }
  close() {
    this.closed = true;
  }
}

module('Acceptance | sessions | live watch', function (hooks) {
  setupApplicationTest(hooks);
  setupSqlite(hooks);

  let project, session, response;

  hooks.beforeEach(async function () {
    const org = this.server.create('scope', {
      type: 'org',
      scope: { id: 'global', type: 'global' },
    });
    project = this.server.create('scope', {
      type: 'project',
      scope: { id: org.id, type: org.type },
    });
    const target = this.server.create('target', {
      scope: project,
      type: TYPE_TARGET_SSH,
    });
    session = this.server.create('session', {
      scope: project,
      status: 'active',
      type: TYPE_TARGET_SSH,
      target,
      user: this.server.create('user', { scopeId: 'global' }),
      authorized_actions: ['read', 'observe'],
    });
    await authenticateSession({
      isGlobal: true,
      account_id: this.server.schema.accounts.first().id,
      user_id: this.server.create('user', { scopeId: 'global' }).id,
    });
    response = {
      observation_token: 'tok',
      web_addresses: ['bad/address', 'one.example.com', 'two.example.com:9203'],
    };
    this.server.post('/sessions/:idMethod', () => response);
    FakeSocket.all = [];
    sinon.stub(window, 'WebSocket').callsFake(function (url, protocol) {
      return new FakeSocket(url, protocol);
    });
  });

  hooks.afterEach(() => sinon.restore());

  const open = () =>
    visit(`/scopes/${project.id}/sessions/${session.id}/watch`);
  const socket = async (n) => {
    await waitUntil(() => FakeSocket.all.length >= n);
    return FakeSocket.all[n - 1];
  };

  test('is linked from the watch dialog', async function (assert) {
    await visit(`/scopes/${project.id}/sessions`);
    await click(`[data-test-session-watch="${session.id}"]`);
    await click('[data-test-session-watch-browser]');
    await socket(1);

    assert.strictEqual(
      currentURL(),
      `/scopes/${project.id}/sessions/${session.id}/watch`,
    );
  });

  test('tries the next worker, draws output and says why it ended', async function (assert) {
    await open();

    const first = await socket(1);
    assert.strictEqual(
      first.url,
      `wss://one.example.com/v1/observe/${session.id}`,
    );
    assert.strictEqual(first.protocol, 'hadd-observe-v1');
    first.onclose({ code: 1006, reason: '' });

    const second = await socket(2);
    second.onopen();
    assert.deepEqual(second.sent, ['tok']);
    second.onmessage({ data: '{"cols":100,"rows":30}' });
    second.onmessage({
      data: new TextEncoder().encode('<b>hello</b>').buffer,
    });
    await waitUntil(() =>
      document.querySelector(TERMINAL).textContent.includes('<b>hello</b>'),
    );
    assert.dom(`${TERMINAL} b`).doesNotExist('output is not HTML');
    assert.dom(TERMINAL).doesNotIncludeText('tok');

    second.onclose({ code: 1000, reason: 'grant_removed' });
    await waitFor(STATE('ended'));
    assert.dom(STATE('ended')).includesText('was removed');
    assert.strictEqual(FakeSocket.all.length, 2, 'it does not reconnect');
  });

  test('shows no text from the worker for an unknown reason', async function (assert) {
    await open();
    const ws = await socket(1);
    ws.onopen();
    ws.onclose({ code: 1000, reason: 'free text' });
    await waitFor(STATE('ended'));

    assert
      .dom(STATE('ended'))
      .includesText('connection to the worker was lost');
    assert.dom(STATE('ended')).doesNotIncludeText('free text');
  });

  test('closes the connection when the page is left', async function (assert) {
    await open();
    const ws = await socket(1);
    ws.onopen();
    await click('[data-test-session-live-back]');

    assert.true(ws.closed);
  });

  test('says when no worker can be reached', async function (assert) {
    await open();
    (await socket(1)).onclose({ code: 1006 });
    (await socket(2)).onclose({ code: 1006 });
    await waitFor(STATE('unreachable'));

    assert.dom(STATE('unreachable')).exists();
  });

  test('offers the command when no worker has a browser listener', async function (assert) {
    response = { observation_token: 'tok' };
    await open();
    await waitFor(STATE('no-listener'));

    assert.dom('[data-test-session-live-command]').includesText(session.id);
    assert.strictEqual(FakeSocket.all.length, 0);
  });

  test('shows a refusal of the controller', async function (assert) {
    this.server.post(
      '/sessions/:idMethod',
      () =>
        new Response(
          400,
          {},
          {
            status: 400,
            code: 'FailedPrecondition',
            message: 'The session can not be watched: session_not_recorded.',
          },
        ),
    );
    await open();
    await waitFor(STATE('refused'));
    await settled();

    assert.dom(STATE('refused')).includesText('can not be watched');
    assert.strictEqual(FakeSocket.all.length, 0);
  });
});
