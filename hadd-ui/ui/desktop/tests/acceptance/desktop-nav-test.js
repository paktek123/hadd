// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

import { module, test } from 'qunit';
import { click, currentURL, visit } from '@ember/test-helpers';
import { setupApplicationTest } from 'desktop/tests/helpers';
import setupStubs from 'api/test-support/handlers/cache-daemon-search';
import sinon from 'sinon';
import WindowMockIPC from '../helpers/window-mock-ipc';

module('Acceptance | project navigation', function (hooks) {
  setupApplicationTest(hooks);
  setupStubs(hooks);

  let projectsURL;

  hooks.beforeEach(function () {
    const org = this.server.create('scope', {
      type: 'org',
      scope: { id: 'global', type: 'global' },
    });
    this.server.create('scope', {
      type: 'project',
      scope: { id: org.id, type: 'org' },
    });
    projectsURL = `/scopes/${org.id}/projects`;

    this.owner.register('service:browser/window', WindowMockIPC);
    this.owner.lookup('service:clusterUrl').rendererClusterUrl =
      window.location.origin;
    this.ipcStub.withArgs('isCacheDaemonRunning').returns(true);
    this.stubCacheDaemonSearch('sessions', 'targets', 'aliases', 'sessions');
    sinon.stub(this.owner.lookup('service:rdp'), 'initialize').resolves();
  });

  test('targets, sessions and settings are a navigation row', async function (assert) {
    await visit(`${projectsURL}/targets`);

    assert.dom('.hadd-desktop-nav a').exists({ count: 3 });
    assert.dom('.hadd-desktop-nav a.active').hasText('Targets');
    assert.dom('.rose-nav-sidebar').doesNotExist();

    await click(`.hadd-desktop-nav [href="${projectsURL}/sessions"]`);

    assert.strictEqual(currentURL(), `${projectsURL}/sessions`);
    assert.dom('.hadd-desktop-nav a.active').hasText('Sessions');
  });
});
