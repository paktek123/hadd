/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Component from '@glimmer/component';
import { action } from '@ember/object';
import { tracked } from '@glimmer/tracking';

/**
 * The detectors the API accepts.
 */
const DETECTORS = [
  'credit_card',
  'iban',
  'email',
  'aws_access_key',
  'jwt',
  'private_key',
  'github_token',
  'slack_token',
  'us_ssn',
  'regex',
];

/**
 * Edits a copy of the rule, so that nothing changes until it is saved.
 */
export default class FormMaskingRuleComponent extends Component {
  // =attributes

  @tracked name;
  @tracked description;
  @tracked detector;
  @tracked regex;
  @tracked replacement;
  @tracked targetIds;
  @tracked enabled;

  detectors = DETECTORS;

  constructor() {
    super(...arguments);
    const { model } = this.args;
    this.name = model.name ?? '';
    this.description = model.description ?? '';
    this.detector = model.detector ?? 'credit_card';
    this.regex = model.regex ?? '';
    this.replacement = model.replacement ?? '';
    this.targetIds = (model.target_ids ?? []).join('\n');
    this.enabled = Boolean(model.enabled);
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
      detector: this.detector,
      // Only the regex detector takes a pattern.
      regex: this.detector === 'regex' ? this.regex : '',
      replacement: this.replacement,
      target_ids: this.targetIds
        .split(/[\n,]/)
        .map((id) => id.trim())
        .filter(Boolean),
      enabled: this.enabled,
    });
  }
}
