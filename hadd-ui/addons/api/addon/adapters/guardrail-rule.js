/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import ApplicationAdapter from './application';

export default class GuardrailRuleAdapter extends ApplicationAdapter {
  // =methods

  /**
   * The API only deletes the version of the rule that is named.
   * @override
   * @param {string} id
   * @param {string} modelName
   * @param {object} snapshot
   * @return {string}
   */
  urlForDeleteRecord(id, modelName, snapshot) {
    const url = super.urlForDeleteRecord(...arguments);
    return `${url}?version=${encodeURIComponent(snapshot.attr('version'))}`;
  }
}
