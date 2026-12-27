/**
 * Copyright Boundary Unlimited contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { Factory } from 'miragejs';
import generateId from '../helpers/id';

export default Factory.extend({
  id: () => generateId('ar_'),
  requester_id: () => generateId('u_'),
  grants: () => ['ids=ttcp_1234567890;type=target;actions=authorize-session'],
  justification: 'incident 42',
  duration_seconds: 3600,
  state: 'pending',
  version: 1,
  created_time: () => new Date().toISOString(),
});
