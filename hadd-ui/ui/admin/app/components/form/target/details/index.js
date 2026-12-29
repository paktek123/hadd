/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: BUSL-1.1
 */

import Component from '@glimmer/component';
import {
  TYPE_TARGET_TCP,
  TYPE_TARGET_RDP,
  TYPE_TARGET_SSH,
  TYPE_TARGET_KUBERNETES,
} from 'api/models/target';
import { service } from '@ember/service';

const icons = {
  ssh: 'terminal-screen',
  tcp: 'network',
  rdp: 'monitor',
  kubernetes: 'kubernetes',
};

export default class FormTargetComponent extends Component {
  // =services

  @service features;

  /**
   * maps resource type with icon
   * @type {object}
   */
  get typeMetas() {
    const types = [TYPE_TARGET_TCP];
    if (this.isSSHEnabled) types.push(TYPE_TARGET_SSH);
    if (this.isRDPEnabled) types.push(TYPE_TARGET_RDP);
    types.push(TYPE_TARGET_KUBERNETES);

    return types.map((type) => ({
      type,
      icon: icons[type],
    }));
  }

  /**
   * returns icons based on the model type
   * unlike other resources, this is needed as we use generic details component for both tcp and ssh
   * @type {string}
   */
  get icon() {
    return icons[this.args.model.type];
  }

  get isRDPEnabled() {
    return this.features.isEnabled('rdp-target');
  }

  get isSSHEnabled() {
    return this.features.isEnabled('ssh-target');
  }

  /**
   * Checks if the injected application credential alert should be shown. RDP
   * targets need injected credentials. SSH targets need them only once they
   * have a host key policy: without one they connect without injection.
   * @type {boolean}
   */
  get showInjectedApplicationCredentialAlert() {
    const { model } = this.args;
    const hasHostKeyPolicy = Boolean(
      model.host_key_policy_keys?.length || model.host_key_policy_cas?.length,
    );
    return (
      !model.isNew &&
      model.injected_application_credential_source_ids.length === 0 &&
      (model.isRDP || (model.isSSH && hasHostKeyPolicy))
    );
  }
}
