// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

import Route from '@ember/routing/route';
import { service } from '@ember/service';

export default class ScopesScopeSessionsWatchRoute extends Route {
  // =services

  @service store;

  // =methods

  model({ session_id }) {
    return this.store.findRecord('session', session_id, { reload: true });
  }
}
