/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import ApplicationSerializer from './application';

export default class MaskingRuleSerializer extends ApplicationSerializer {
  // =methods

  /**
   * The API leaves out empty values. Sets them, so that a reloaded rule does
   * not keep what it had before, for example showing a disabled rule as
   * enabled.
   * @override
   * @param {Model} typeClass
   * @param {object} hash
   * @return {object}
   */
  normalize(typeClass, hash) {
    return super.normalize(typeClass, {
      name: '',
      description: '',
      regex: '',
      replacement: '',
      target_ids: [],
      enabled: false,
      ...hash,
    });
  }
}
