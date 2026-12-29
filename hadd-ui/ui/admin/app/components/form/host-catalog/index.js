/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: BUSL-1.1
 */

import Component from '@glimmer/component';
import { action } from '@ember/object';
import { assert } from '@ember/debug';
import {
  TYPES_HOST_CATALOG,
  TYPES_HOST_CATALOG_PLUGIN,
  TYPE_HOST_CATALOG_PLUGIN_AWS,
  TYPE_HOST_CATALOG_PLUGIN_AZURE,
  TYPE_HOST_CATALOG_PLUGIN_GCP,
  TYPE_HOST_CATALOG_PLUGIN_OCI,
  TYPE_HOST_CATALOG_PLUGIN_ALICLOUD,
  TYPE_HOST_CATALOG_PLUGIN_AWSRDS,
  TYPE_HOST_CATALOG_PLUGIN_KUBERNETES,
  TYPE_HOST_CATALOG_STATIC,
} from 'api/models/host-catalog';
import awsHostCatalogFormComponent from './aws';
import azureHostCatalogFormComponent from './azure';
import gcpHostCatalogFormComponent from './gcp';
import ociHostCatalogFormComponent from './oci';
import alicloudHostCatalogFormComponent from './alicloud';
import awsrdsHostCatalogFormComponent from './awsrds';
import kubernetesHostCatalogFormComponent from './kubernetes';
import staticHostCatalogFormComponent from './static';

const modelCompositeTypeToComponent = {
  [TYPE_HOST_CATALOG_PLUGIN_AWS]: awsHostCatalogFormComponent,
  [TYPE_HOST_CATALOG_PLUGIN_AZURE]: azureHostCatalogFormComponent,
  [TYPE_HOST_CATALOG_PLUGIN_GCP]: gcpHostCatalogFormComponent,
  [TYPE_HOST_CATALOG_PLUGIN_OCI]: ociHostCatalogFormComponent,
  [TYPE_HOST_CATALOG_PLUGIN_ALICLOUD]: alicloudHostCatalogFormComponent,
  [TYPE_HOST_CATALOG_PLUGIN_AWSRDS]: awsrdsHostCatalogFormComponent,
  [TYPE_HOST_CATALOG_PLUGIN_KUBERNETES]: kubernetesHostCatalogFormComponent,
  [TYPE_HOST_CATALOG_STATIC]: staticHostCatalogFormComponent,
};

// OCI and Alibaba Cloud show a generic icon.
const icons = [
  'aws-color',
  'azure-color',
  'gcp-color',
  'server',
  'server',
  'aws-color',
  'kubernetes-color',
];

export default class FormHostCatalogIndexComponent extends Component {
  // =properties
  hostCatalogTypes = TYPES_HOST_CATALOG;
  /**
   * maps resource type with icon
   * @type {object}
   */
  get mapResourceTypeWithIcon() {
    return TYPES_HOST_CATALOG_PLUGIN.reduce(
      (obj, plugin, i) => ({ ...obj, [plugin]: icons[i] }),
      {},
    );
  }

  /**
   * Returns the host catalog form component associated with the model's composite type
   * @type {Component}
   */
  get hostCatalogFormComponent() {
    const component =
      modelCompositeTypeToComponent[this.args.model.compositeType];
    assert(
      `Mapped component must exist for host catalog composite type: ${this.args.model.compositeType}`,
      component,
    );
    return component;
  }

  // =actions

  @action
  toggleDisableCredentialRotation(model) {
    model.disable_credential_rotation = !model.disable_credential_rotation;
  }
}
