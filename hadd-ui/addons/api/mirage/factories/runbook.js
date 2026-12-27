/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { Factory } from 'miragejs';
import generateId from '../helpers/id';

export default Factory.extend({
  id: () => generateId('rb_'),
  name: (i) => `runbook-${i}`,
  interpreter: 'sh',
  commit_sha: '0123456789012345678901234567890123456789',
  script_path: 'scripts/restart.sh',
  version: 1,
});
