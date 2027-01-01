/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: BUSL-1.1
 */

import Component from '@glimmer/component';
import { assert } from '@ember/debug';
import databaseTargetForm from './database';
import httpTargetForm from './http';
import kubernetesTargetForm from './kubernetes';
import rdpTargetForm from './rdp';
import sshTargetForm from './ssh';
import tcpTargetForm from './tcp';

const modelTypeToComponent = {
  http: httpTargetForm,
  kubernetes: kubernetesTargetForm,
  mongodb: databaseTargetForm,
  mssql: databaseTargetForm,
  mysql: databaseTargetForm,
  postgres: databaseTargetForm,
  rdp: rdpTargetForm,
  redis: databaseTargetForm,
  ssh: sshTargetForm,
  tcp: tcpTargetForm,
};

export default class FormTargetIndex extends Component {
  get targetFormComponent() {
    const component = modelTypeToComponent[this.args.model.type];
    assert(
      `Mapped component must exist for target type: ${this.args.model.type}`,
      component,
    );
    return component;
  }
}
