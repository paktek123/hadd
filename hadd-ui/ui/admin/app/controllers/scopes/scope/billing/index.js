/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Controller from '@ember/controller';
import { action } from '@ember/object';
import { tracked } from '@glimmer/tracking';

export default class ScopesScopeBillingIndexController extends Controller {
  // =attributes

  queryParams = ['start', 'end'];

  @tracked start = null;
  @tracked end = null;

  // =actions

  @action
  setMonth(key, { target }) {
    this[key] = target.value || null;
  }
}
