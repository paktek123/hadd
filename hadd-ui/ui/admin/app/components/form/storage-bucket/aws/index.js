/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: BUSL-1.1
 */

import Component from '@glimmer/component';
import { service } from '@ember/service';
import {
  TYPES_CREDENTIALS,
  TYPE_CREDENTIAL_DYNAMIC,
} from 'api/models/storage-bucket';

export default class FormStorageBucketAwsIndexComponent extends Component {
  // =attributes
  @service features;

  /**
   * Returns an array of available credential types.
   * @type {array}
   */
  get credentials() {
    // hadd refuses `role_arn`.
    return TYPES_CREDENTIALS.filter(
      (type) =>
        type !== TYPE_CREDENTIAL_DYNAMIC ||
        this.features.isEnabled('storage-bucket-role-arn'),
    );
  }

  /**
   * Returns true if credential type is dynamic.
   * @type {boolean}
   */
  get showDynamicCredentials() {
    return this.args.model.credentialType === TYPE_CREDENTIAL_DYNAMIC;
  }
}
