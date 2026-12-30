/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import BaseModel from './base';
import { attr } from '@ember-data/model';

/**
 * A stored rule that redacts matching text in what a target sends back.
 */
export default class MaskingRuleModel extends BaseModel {
  // =attributes

  @attr('string') name;
  @attr('string') description;
  @attr('string') detector;
  @attr('string') regex;
  @attr('string') replacement;
  @attr() target_ids;
  @attr('boolean') enabled;
  @attr('number') version;
}
