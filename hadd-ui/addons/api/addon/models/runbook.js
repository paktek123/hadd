/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import BaseModel from './base';
import { attr } from '@ember-data/model';

/**
 * A parameterised script pinned to a commit. The script body is never
 * returned by the API.
 */
export default class RunbookModel extends BaseModel {
  // =attributes

  @attr('string') name;
  @attr('string') description;
  @attr('string') interpreter;
  @attr('string') commit_sha;
  @attr('string') script_path;
  @attr('string') repository;
  @attr() parameters;
  @attr() selector;
  @attr('number') version;

  /**
   * Set by the server once the pinned script has been checked.
   */
  @attr('string', { readOnly: true }) script_sha256;
}
