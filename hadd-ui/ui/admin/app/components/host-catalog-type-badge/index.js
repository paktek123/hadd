/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: BUSL-1.1
 */

import Component from '@glimmer/component';
import { TYPES_HOST_CATALOG_PLUGIN } from 'api/models/host-catalog';
export default class HostCatalogTypeComponent extends Component {
  /**
   * Display icons only for plugin compositeTypes.
   * @type {string}
   */
  get icon() {
    const { compositeType } = this.args.model;
    if (!TYPES_HOST_CATALOG_PLUGIN.includes(compositeType)) return false;
    // OCI and Alibaba Cloud show a generic icon.
    if (['oci', 'alicloud'].includes(compositeType)) return 'server';
    if (compositeType === 'awsrds') return 'aws-color';
    return `${compositeType}-color`;
  }
}
