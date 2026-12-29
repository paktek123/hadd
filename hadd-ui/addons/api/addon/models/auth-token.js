/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: BUSL-1.1
 */

import GeneratedAuthTokenModel from '../generated/models/auth-token';
import { attr } from '@ember-data/model';

export default class AuthTokenModel extends GeneratedAuthTokenModel {
  // =attributes

  // The token value is deliberately not declared, so it is never kept.
  @attr('string', { readOnly: true }) user_id;
  @attr('string', { readOnly: true }) auth_method_id;
  @attr('date', { readOnly: true }) created_time;
  @attr('date', { readOnly: true }) approximate_last_used_time;
  @attr('date', { readOnly: true }) expiration_time;
}
