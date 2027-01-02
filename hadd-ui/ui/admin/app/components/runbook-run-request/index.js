/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Component from '@glimmer/component';
import { tracked } from '@glimmer/tracking';
import { action } from '@ember/object';
import { service } from '@ember/service';
import runbookParameterError from 'admin/utils/runbook-parameter';
import visibleText from 'admin/utils/visible-text';

const MAX_MINUTES = 7 * 24 * 60;

// One parameter of the form, starting at its default.
class Field {
  @tracked value;
  @tracked error;

  constructor(parameter) {
    this.parameter = parameter;
    this.name = parameter.name;
    this.isRequired = Boolean(parameter.required) && !parameter.has_default;
    this.value = parameter.has_default ? (parameter.default ?? '') : '';
    this.defaultValue = parameter.has_default
      ? visibleText(JSON.stringify(parameter.default ?? ''))
      : undefined;
    const choices =
      parameter.type === 'bool'
        ? ['true', 'false']
        : parameter.type === 'enum'
          ? parameter.allowed_values
          : undefined;
    this.choices = choices?.map((value) => ({
      value,
      label: visibleText(value),
    }));
  }

  // An optional parameter without a default is left out while it is empty.
  get isSent() {
    const { required, has_default } = this.parameter;
    return Boolean(required || has_default || this.value !== '');
  }
}

/**
 * Asks for a run of a runbook: authorizes a session on one of its targets, or
 * takes one the user authorized, and requests the run over it. The page never
 * keeps a session authorization token.
 */
export default class RunbookRunRequestComponent extends Component {
  // =services

  @service intl;
  @service store;
  @service runbookRuns;

  // =attributes

  fields = (this.args.runbook.parameters ?? []).map(
    (parameter) => new Field(parameter),
  );

  @tracked targets;
  @tracked targetId;
  @tracked sessionId = '';
  @tracked ttlMinutes = '60';
  @tracked ttlError;
  @tracked message;
  @tracked run;
  @tracked isBusy = false;

  constructor() {
    super(...arguments);
    this.loadTargets();
  }

  get hasNoTargets() {
    return this.targets?.length === 0;
  }

  // =methods

  // The ssh targets of the runbook's project that the runbook applies to.
  async loadTargets() {
    const { runbook } = this.args;
    const scope_id = runbook.scopeID;
    let targets = [];
    try {
      const found = await this.store.query('target', {
        scope_id,
        query: { filters: { scope_id: [{ equals: scope_id }] } },
      });
      const selector = runbook.selector ?? {};
      targets = Array.from(found).filter(
        (target) =>
          target.isSSH &&
          (selector.all_targets ||
            selector.target_ids?.includes(target.id) ||
            selector.scope_ids?.includes(scope_id)),
      );
    } catch {
      // A session id can still be typed in.
    }
    if (this.isDestroying) return;
    this.targets = targets.map(({ id, displayName }) => ({ id, displayName }));
    this.targetId = targets[0]?.id;
  }

  // Returns what to send, or undefined after marking what is wrong.
  validate() {
    let valid = true;
    const parameters = {};
    for (const field of this.fields) {
      field.error = undefined;
      if (!field.isSent) continue;
      const error = runbookParameterError(field.parameter, field.value);
      if (error) {
        field.error = this.intl.t(
          `resources.runbook.run-request.errors.${error}`,
        );
        valid = false;
      }
      parameters[field.name] = field.value;
    }
    const minutes = Number(this.ttlMinutes);
    const ttlValid =
      Number.isInteger(minutes) && minutes >= 1 && minutes <= MAX_MINUTES;
    this.ttlError = ttlValid
      ? undefined
      : this.intl.t('resources.runbook.run-request.errors.ttl');
    if (valid && ttlValid) return { parameters, ttl: minutes * 60 };
  }

  // The server's message, unless it repeats a value that was typed in.
  errorText(error, parameters) {
    const text = error.errors?.[0]?.detail || error.errors?.[0]?.message;
    const repeats = Object.values(parameters).some(
      (value) => value && text?.includes(value),
    );
    if (error.errors?.[0]?.isForbidden) {
      return this.intl.t('resources.runbook.run-request.errors.refused');
    }
    return text && !repeats
      ? text
      : this.intl.t('resources.runbook.run-request.errors.failed');
  }

  // =actions

  @action
  setValue(object, key, { target }) {
    object[key] = target.value;
  }

  @action
  async submit(event) {
    event.preventDefault();
    if (this.isBusy) return;
    this.message = undefined;
    const input = this.validate();
    if (!input) return;
    let sessionId = this.sessionId.trim();
    const authorizedHere = !sessionId;
    if (authorizedHere && !this.targetId) {
      this.message = this.intl.t('resources.runbook.run-request.errors.target');
      return;
    }

    this.isBusy = true;
    try {
      if (authorizedHere) {
        try {
          sessionId = await this.runbookRuns.authorizeSession(this.targetId);
        } catch {
          // The text of a failed authorization is always the same.
          this.message = this.intl.t(
            'resources.runbook.run-request.errors.authorize',
          );
          return;
        }
      }
      const id = await this.runbookRuns.request(
        this.args.runbook.id,
        sessionId,
        input.parameters,
        input.ttl,
      );
      let status = 'pending';
      try {
        const runs = await this.runbookRuns.list(this.args.runbook.scopeID);
        status = runs.find((run) => run.id === id)?.status ?? status;
      } catch {
        // A new run waits for approval.
      }
      this.run = {
        id,
        sessionId,
        authorizedHere,
        isApproved: status === 'approved',
      };
    } catch (error) {
      this.message = this.errorText(error, input.parameters);
    } finally {
      this.isBusy = false;
    }
  }
}
