// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

import Component from '@glimmer/component';
import { action } from '@ember/object';
import { service } from '@ember/service';
import { tracked } from '@glimmer/tracking';

/**
 * Shows the commands that watch or moderate a live session, and links to the
 * page that watches it in the browser.
 */
export default class SessionsWatchComponent extends Component {
  // =services
  @service can;
  @service session;

  // =attributes
  @tracked isOpen = false;

  /**
   * The commands the signed-in user may run. There are none for their own
   * session.
   * @type {object[]}
   */
  get commands() {
    const record = this.args.session;
    if (record.user_id === this.session.data?.authenticated?.user_id) {
      return [];
    }
    return [
      { ability: 'observe', name: 'watch' },
      { ability: 'moderate', name: 'moderate' },
    ]
      .filter(({ ability }) => this.can.can(`${ability} session`, record))
      .map(({ name }) => ({
        name,
        command: `hadd sessions ${name} -id ${record.id}`,
      }));
  }

  // =actions

  @action
  toggle() {
    this.isOpen = !this.isOpen;
  }
}
