/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { Factory } from 'miragejs';
import generateId from '../helpers/id';

export default Factory.extend({
  id: () => generateId('mkr_'),
  name: (i) => `masking-rule-${i}`,
  detector: 'email',
  target_ids: () => ['tssh_1234567890'],
  enabled: true,
  version: 1,
});
