/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import BaseModel from './base';
import { attr } from '@ember-data/model';

/**
 * A stored rule that denies matching commands on ssh sessions with injected
 * credentials, or holds them for review.
 */
export default class GuardrailRuleModel extends BaseModel {
  // =attributes

  @attr('string') name;
  @attr('string') description;
  @attr('string') match_kind;
  @attr('string') pattern;
  @attr('string') action;
  @attr() target_ids;
  @attr('string') message;
  @attr('boolean') enabled;
  @attr('number') version;
}
