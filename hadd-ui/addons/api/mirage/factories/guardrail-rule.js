/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { Factory } from 'miragejs';
import generateId from '../helpers/id';

export default Factory.extend({
  id: () => generateId('grr_'),
  name: (i) => `guardrail-rule-${i}`,
  match_kind: 'prefix',
  pattern: 'reboot',
  action: 'deny',
  target_ids: () => ['tssh_1234567890'],
  enabled: true,
  version: 1,
});
