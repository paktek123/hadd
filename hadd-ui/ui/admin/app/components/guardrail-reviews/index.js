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

/**
 * The pending guardrail reviews of a project. A command is fetched only when
 * asked for, and lives only in this component.
 */
export default class GuardrailReviewsComponent extends Component {
  // =services

  @service intl;
  @service session;
  @service flashMessages;
  @service guardrailReviews;

  // =attributes

  @tracked reviews;
  @tracked isForbidden = false;
  // The review whose command is shown.
  @tracked shown;
  // "Run even though it's blocked", for the review that is shown.
  @tracked runEvenIfBlocked = false;

  constructor() {
    super(...arguments);
    this.load();
  }

  // An empty list is falsy in a template, so it needs its own getter.
  get hasNoReviews() {
    return this.reviews?.length === 0;
  }

  get rows() {
    const userID = this.session.data?.authenticated?.user_id;
    return this.reviews?.map((review) => ({
      ...review,
      expireDate: new Date(review.expire_time),
      // Only the AI analyzer can rate a command block after it is approved.
      isAnalyzer: Boolean(review.rule_id?.startsWith('analyzer:')),
      // Nobody decides their own review.
      isOwn: review.requester_id === userID,
    }));
  }

  // =methods

  async load() {
    try {
      const reviews = await this.guardrailReviews.list(this.args.scopeId);
      if (!this.isDestroying) this.reviews = reviews;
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
    // The API answers "forbidden" for a missing grant and for a review that is
    // no longer pending.
    const message = error.errors?.[0]?.isForbidden
      ? this.intl.t('resources.guardrail-review.messages.refused')
      : error.message;
    this.flashMessages.danger(message, {
      color: 'critical',
      title: this.intl.t('states.error'),
      sticky: true,
      dismiss: (flash) => flash.destroyMessage(),
    });
  }

  async decide(review, verb, options) {
    try {
      await this.guardrailReviews[verb](review.id, options);
      this.flashMessages.success(
        this.intl.t('notifications.save-success'),
        {
          color: 'success',
          title: this.intl.t('states.success'),
          dismiss: (flash) => flash.destroyMessage(),
        },
      );
    } catch (error) {
      this.notify(error);
    }
    this.shown = undefined;
    await this.load();
  }

  // =actions

  @action
  @loading
  async view(review) {
    this.shown = undefined;
    this.runEvenIfBlocked = false;
    try {
      const item = await this.guardrailReviews.read(review.id);
      this.shown = {
        ...review,
        command: visibleText(item.command),
        isMasked: Boolean(item.command_masked),
      };
    } catch (error) {
      this.notify(error);
    }
  }

  @action
  toggleRunEvenIfBlocked({ target }) {
    this.runEvenIfBlocked = target.checked;
  }

  @action
  close() {
    this.shown = undefined;
  }

  @action
  @confirm('resources.guardrail-review.questions.approve')
  @loading
  async approve(review, runEvenIfBlocked) {
    await this.decide(review, 'approve', {
      runEvenIfBlocked: review.isAnalyzer && runEvenIfBlocked,
    });
  }

  @action
  @confirm('resources.guardrail-review.questions.deny')
  @loading
  async deny(review) {
    await this.decide(review, 'deny');
  }
}
