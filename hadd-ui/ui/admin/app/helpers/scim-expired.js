/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

import { helper } from '@ember/component/helper';

export default helper(([expirationTime]) => {
  return new Date(expirationTime) <= new Date();
});
