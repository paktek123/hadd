// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

import Component from '@glimmer/component';
import { action } from '@ember/object';

const toText = (entries) =>
  (entries ?? []).map(({ value }) => value).join('\n');

export default class FormTargetHostKeyPolicyComponent extends Component {
  get keys() {
    return toText(this.args.model.host_key_policy_keys);
  }

  get cas() {
    return toText(this.args.model.host_key_policy_cas);
  }

  /**
   * Stores one entry per non-blank line.
   * @param {string} field
   * @param {Event} event
   */
  @action
  setEntries(field, { target }) {
    this.args.model[field] = target.value
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean)
      .map((value) => ({ value }));
  }
}
