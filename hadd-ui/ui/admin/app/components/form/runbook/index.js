/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Component from '@glimmer/component';
import { action } from '@ember/object';
import { tracked } from '@glimmer/tracking';

export const PARAMETER_TYPES = ['string', 'int', 'enum', 'bool'];

const toList = (text) =>
  text
    .split(/[\n,]/)
    .map((value) => value.trim())
    .filter(Boolean);

/**
 * The editable copy of one runbook parameter. Numbers are kept as text so
 * that 64-bit bounds are not rounded.
 */
class ParameterDraft {
  @tracked name;
  @tracked type;
  @tracked required;
  @tracked regex;
  @tracked allowedValues;
  @tracked min;
  @tracked max;
  @tracked maxLength;
  @tracked hasDefault;
  @tracked defaultValue;

  constructor(parameter = {}) {
    this.name = parameter.name ?? '';
    this.type = parameter.type ?? 'string';
    this.required = Boolean(parameter.required);
    this.regex = parameter.regex ?? '';
    this.allowedValues = (parameter.allowed_values ?? []).join(', ');
    this.min = parameter.min ?? '';
    this.max = parameter.max ?? '';
    this.maxLength = parameter.max_length || '';
    this.hasDefault = Boolean(parameter.has_default);
    this.defaultValue = parameter.default ?? '';
  }

  get isString() {
    return this.type === 'string';
  }

  get isInt() {
    return this.type === 'int';
  }

  get isEnum() {
    return this.type === 'enum';
  }

  /**
   * Only the settings of the chosen type are sent.
   * @return {object}
   */
  toJSON() {
    const json = {
      name: this.name.trim(),
      type: this.type,
      required: this.required,
      has_default: this.hasDefault,
    };
    if (this.hasDefault) json.default = this.defaultValue;
    if (this.isString) json.regex = this.regex;
    if (this.isEnum) json.allowed_values = toList(this.allowedValues);
    if (this.isInt) {
      if (String(this.min).trim()) json.min = String(this.min).trim();
      if (String(this.max).trim()) json.max = String(this.max).trim();
    }
    if (Number(this.maxLength)) json.max_length = Number(this.maxLength);
    return json;
  }
}

export default class FormRunbookComponent extends Component {
  // =attributes

  types = PARAMETER_TYPES;

  @tracked name;
  @tracked description;
  @tracked commitSha;
  @tracked scriptPath;
  @tracked repository;
  @tracked allTargets;
  @tracked targetIds;
  @tracked scopeIds;
  @tracked parameters;

  constructor() {
    super(...arguments);
    const { model } = this.args;
    const selector = model.selector ?? {};
    this.name = model.name ?? '';
    this.description = model.description ?? '';
    this.commitSha = model.commit_sha ?? '';
    this.scriptPath = model.script_path ?? '';
    this.repository = model.repository ?? '';
    this.allTargets = Boolean(selector.all_targets);
    this.targetIds = (selector.target_ids ?? []).join('\n');
    this.scopeIds = (selector.scope_ids ?? []).join('\n');
    this.parameters = (model.parameters ?? []).map(
      (parameter) => new ParameterDraft(parameter),
    );
  }

  // =actions

  @action
  setValue(object, key, { target }) {
    object[key] = target.type === 'checkbox' ? target.checked : target.value;
  }

  @action
  addParameter() {
    this.parameters = [...this.parameters, new ParameterDraft()];
  }

  @action
  removeParameter(parameter) {
    this.parameters = this.parameters.filter((item) => item !== parameter);
  }

  @action
  submit(event) {
    event.preventDefault();
    const selector = this.allTargets
      ? { all_targets: true }
      : {
          target_ids: toList(this.targetIds),
          scope_ids: toList(this.scopeIds),
        };
    this.args.submit({
      name: this.name.trim(),
      description: this.description,
      interpreter: 'sh',
      commit_sha: this.commitSha.trim(),
      script_path: this.scriptPath.trim(),
      repository: this.repository.trim(),
      selector,
      parameters: this.parameters.map((parameter) => parameter.toJSON()),
    });
  }
}
