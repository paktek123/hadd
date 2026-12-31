/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import Component from '@glimmer/component';
import { tracked } from '@glimmer/tracking';
import { service } from '@ember/service';
import { action } from '@ember/object';
import { loading } from 'ember-loading';
import { confirm } from 'core/decorators/confirm';
import visibleText from 'admin/utils/visible-text';

// A value as a quoted string, so that spaces, line feeds and characters that
// hide or reorder text can all be seen.
const quoted = (value) => visibleText(JSON.stringify(value ?? ''));

/**
 * The runbook runs of a project. The values of a run are fetched only when
 * asked for, and live only in this component.
 */
export default class RunbookRunsComponent extends Component {
  // =services

  @service intl;
  @service session;
  @service flashMessages;
  @service runbookRuns;

  // =attributes

  @tracked runs;
  @tracked isForbidden = false;
  // The run whose values are shown.
  @tracked shown;
  // The server answers only one read of a run for each user, so what was read
  // is kept to be shown again.
  #read = new Map();

  constructor() {
    super(...arguments);
    this.load();
  }

  // An empty list is falsy in a template, so it needs its own getter.
  get hasNoRuns() {
    return this.runs?.length === 0;
  }

  get rows() {
    const userID = this.session.data?.authenticated?.user_id;
    return this.runs?.map((run) => ({
      ...run,
      expireDate: new Date(run.expiration_time),
      // Nobody decides their own run.
      canDecide: run.status === 'pending' && run.requester_id !== userID,
    }));
  }

  // =methods

  async load() {
    try {
      const runs = await this.runbookRuns.list(this.args.scopeId);
      if (!this.isDestroying) this.runs = runs;
    } catch (error) {
      if (this.isDestroying) return;
      if (error.errors?.[0]?.isForbidden) {
        this.isForbidden = true;
      } else {
        this.notify(error);
      }
    }
  }

  notify(error) {
    const message = error.errors?.[0]?.isForbidden
      ? this.intl.t('resources.runbook-run.messages.refused')
      : error.message;
    this.flashMessages.danger(message, {
      color: 'critical',
      title: this.intl.t('states.error'),
      sticky: true,
      dismiss: (flash) => flash.destroyMessage(),
    });
  }

  async decide(run, approve) {
    try {
      await this.runbookRuns.decide(run.id, approve);
      this.flashMessages.success(this.intl.t('notifications.save-success'), {
        color: 'success',
        title: this.intl.t('states.success'),
        dismiss: (flash) => flash.destroyMessage(),
      });
    } catch (error) {
      this.notify(error);
    }
    this.shown = undefined;
    await this.load();
  }

  show(run, item) {
    this.shown = {
      id: run.id,
      canDecide: run.canDecide,
      name: visibleText(item.name),
      repository: visibleText(item.repository),
      commit: visibleText(item.commit_sha),
      scriptPath: visibleText(item.script_path),
      scriptHash: visibleText(item.script_sha256),
      target: run.target_id,
      session: run.session_id,
      requester: run.requester_id,
      parameters: (item.parameters ?? []).map((parameter) => ({
        name: visibleText(parameter.name),
        value: quoted(parameter.value),
        defaultValue: parameter.has_default
          ? quoted(parameter.default_value)
          : undefined,
      })),
    };
  }

  // =actions

  @action
  view(run) {
    const item = this.#read.get(run.id);
    if (item) {
      this.show(run, item);
    } else {
      this.fetch(run);
    }
  }

  @action
  @confirm('resources.runbook-run.questions.read')
  @loading
  async fetch(run) {
    this.shown = undefined;
    try {
      const item = await this.runbookRuns.read(run.id);
      this.#read.set(run.id, item);
      this.show(run, item);
    } catch (error) {
      this.notify(error);
    }
  }

  @action
  close() {
    this.shown = undefined;
  }

  @action
  @confirm('resources.runbook-run.questions.approve')
  @loading
  async approve(run) {
    await this.decide(run, true);
  }

  @action
  @confirm('resources.runbook-run.questions.deny')
  @loading
  async deny(run) {
    await this.decide(run, false);
  }
}
