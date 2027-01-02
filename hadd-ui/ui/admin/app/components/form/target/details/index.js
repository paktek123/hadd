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
  TYPE_TARGET_HTTP,
  TYPE_TARGET_POSTGRES,
  TYPE_TARGET_MYSQL,
  TYPE_TARGET_MONGODB,
  TYPE_TARGET_MSSQL,
  TYPE_TARGET_REDIS,
} from 'api/models/target';
import { service } from '@ember/service';
import { action } from '@ember/object';

const icons = {
  ssh: 'terminal-screen',
  tcp: 'network',
  rdp: 'monitor',
  kubernetes: 'kubernetes',
  http: 'globe',
  postgres: 'database',
  mysql: 'database',
  mongodb: 'database',
  mssql: 'database',
  redis: 'database',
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
    types.push(TYPE_TARGET_HTTP);
    types.push(TYPE_TARGET_POSTGRES);
    types.push(TYPE_TARGET_MYSQL);
    types.push(TYPE_TARGET_MONGODB);
    types.push(TYPE_TARGET_MSSQL);
    types.push(TYPE_TARGET_REDIS);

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
   * Checks if the injected application credential alert should be shown.
   * Database targets always need injected credentials. SSH targets need them
   * only once they have a host key policy: without one they connect without
   * injection.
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
      (model.isDatabase || (model.isSSH && hasHostKeyPolicy))
    );
  }

  // =actions

  /**
   * Sets the scheme of an http target. TLS trust settings only apply to https,
   * so they are cleared for http.
   * @param {object} event
   */
  @action
  changeScheme({ target: { value } }) {
    this.args.model.scheme = value;
    if (value === 'http') {
      this.args.model.ca_certificate = null;
      this.args.model.tls_server_name = null;
    }
  }
}
