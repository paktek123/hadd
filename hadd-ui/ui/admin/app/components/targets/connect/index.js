/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Component from '@glimmer/component';
import { action } from '@ember/object';
import { service } from '@ember/service';
import { tracked } from '@glimmer/tracking';

// The `hadd connect` subcommand of each target type; tcp has none. mssql has
// none here either: the plain command is the documented way to reach an
// injected SQL Server target.
const SUBCOMMANDS = {
  ssh: 'ssh',
  rdp: 'rdp',
  http: 'http',
  kubernetes: 'kube',
  postgres: 'postgres',
  mysql: 'mysql',
  mongodb: 'mongo',
};

/**
 * How to reach a target from its card. A browser cannot open the connection, so
 * a user who may connect is given the command to run. Others can ask for access.
 */
export default class TargetsConnectComponent extends Component {
  // =services

  @service store;

  // =attributes

  @tracked isOpen = false;

  /**
   * @type {string}
   */
  get command() {
    const { id, type } = this.args.target;
    const address =
      this.store.adapterFor('application').host || window.location.origin;
    return [
      'hadd connect',
      SUBCOMMANDS[type],
      `-target-id=${id}`,
      `-addr=${address}`,
    ]
      .filter(Boolean)
      .join(' ');
  }

  // =actions

  @action
  toggle() {
    this.isOpen = !this.isOpen;
  }
}
