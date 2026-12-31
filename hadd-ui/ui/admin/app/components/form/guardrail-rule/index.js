/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Component from '@glimmer/component';
import { action } from '@ember/object';
import { tracked } from '@glimmer/tracking';

/**
 * Edits a copy of the rule, so that nothing changes until it is saved.
 */
export default class FormGuardrailRuleComponent extends Component {
  // =attributes

  @tracked name;
  @tracked description;
  @tracked matchKind;
  @tracked pattern;
  @tracked targetIds;
  @tracked message;
  @tracked enabled;
  // Not `action`, which is the decorator below.
  @tracked ruleAction;

  constructor() {
    super(...arguments);
    const { model } = this.args;
    this.name = model.name ?? '';
    this.description = model.description ?? '';
    this.matchKind = model.match_kind ?? 'prefix';
    this.pattern = model.pattern ?? '';
    this.targetIds = (model.target_ids ?? []).join('\n');
    this.message = model.message ?? '';
    this.enabled = Boolean(model.enabled);
    this.ruleAction = model.action ?? 'deny';
  }

  // =actions

  @action
  setValue(field, { target }) {
    this[field] = target.type === 'checkbox' ? target.checked : target.value;
  }

  /**
   * @param {Event} event
   */
  @action
  submit(event) {
    event.preventDefault();
    this.args.submit({
      name: this.name.trim(),
      description: this.description.trim(),
      match_kind: this.matchKind,
      pattern: this.pattern,
      target_ids: this.targetIds
        .split(/[\n,]/)
        .map((id) => id.trim())
        .filter(Boolean),
      message: this.message,
      enabled: this.enabled,
      action: this.ruleAction,
    });
  }
}
