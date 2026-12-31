/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Component from '@glimmer/component';
import { action } from '@ember/object';
import { service } from '@ember/service';
import { tracked } from '@glimmer/tracking';

// The pages linked outside the Admin group of a project
const PRIMARY_ROUTES = [
  'scopes.scope.targets',
  'scopes.scope.sessions',
  'scopes.scope.access-requests',
];

/**
 * The Admin group of the scope navigation (#670). It starts open on the pages
 * it links to, and the button opens or closes it for the current page.
 */
export default class ScopeNavAdminComponent extends Component {
  // =services

  @service router;

  // =attributes

  @tracked choice = null;

  /**
   * @type {boolean}
   */
  get isOpen() {
    if (this.choice && this.choice.url === this.router.currentURL) {
      return this.choice.isOpen;
    }
    const current = this.router.currentRouteName ?? '';
    return !PRIMARY_ROUTES.some(
      (route) => current === route || current.startsWith(`${route}.`),
    );
  }

  /**
   * @type {boolean}
   */
  get isHidden() {
    return Boolean(this.args.isCollapsible) && !this.isOpen;
  }

  // =actions

  @action
  toggle() {
    this.choice = { url: this.router.currentURL, isOpen: !this.isOpen };
  }
}
