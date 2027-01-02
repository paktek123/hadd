// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

import Component from '@glimmer/component';
import { service } from '@ember/service';
import { tracked } from '@glimmer/tracking';
import { modifier } from 'ember-modifier';
import { isWorkerAddress, watchSession } from 'admin/utils/observe-stream';

/**
 * Watches a live session, read only.
 */
export default class SessionsLiveComponent extends Component {
  // =services

  @service store;

  // =attributes

  @tracked state = 'connecting';
  @tracked endReason;
  @tracked errorMessage;

  #close;
  #destroyed = false;

  get command() {
    return `hadd sessions watch -id ${this.args.session.id}`;
  }

  // =methods

  willDestroy() {
    super.willDestroy(...arguments);
    this.#destroyed = true;
    this.#close?.();
  }

  // =modifiers

  /**
   * Draws the session in the element it is applied to.
   */
  attach = modifier((element) => {
    this.start(element);
  });

  /**
   * Asks the controller for an observation token and connects to a worker.
   * The token is kept in local variables only.
   * @param {Element} element
   */
  async start(element) {
    const { id } = this.args.session;
    const adapter = this.store.adapterFor('application');
    let response;
    try {
      response = await adapter.ajax(
        `${adapter.buildURL()}/sessions/${id}:observe`,
        'POST',
        { data: {} },
      );
    } catch (e) {
      if (this.#destroyed) return;
      this.errorMessage = e.errors?.[0]?.detail;
      this.state = 'refused';
      return;
    }
    if (this.#destroyed) return;

    const addresses = (response?.web_addresses ?? []).filter(isWorkerAddress);
    const token = response?.observation_token;
    if (!addresses.length || !token) {
      this.state = 'no-listener';
      return;
    }
    this.#close = watchSession(element, {
      sessionId: id,
      addresses,
      token,
      onOpen: () => {
        if (!this.#destroyed) this.state = 'watching';
      },
      onEnd: (reason) => {
        if (this.#destroyed) return;
        if (reason === 'unreachable') {
          this.state = 'unreachable';
        } else {
          this.endReason = reason;
          this.state = 'ended';
        }
      },
    });
  }
}
