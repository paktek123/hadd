/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: BUSL-1.1
 */

import ApplicationSerializer from './application';
import {
  TYPE_TARGET_SSH,
  TYPE_TARGET_KUBERNETES,
  TYPE_TARGET_HTTP,
  TYPE_TARGET_POSTGRES,
  TYPE_TARGET_MYSQL,
  TYPE_TARGET_MONGODB,
  TYPE_TARGET_MSSQL,
  TYPE_TARGET_REDIS,
} from '../models/target';

export default class TargetSerializer extends ApplicationSerializer {
  // =methods

  /**
   * If `adapterOptions.hostSets` is set to an array of host set models,
   * the resulting target serialization should include **only host sets**
   * and the version.
   * If `adapterOptions.credentialSources` is set to an array of
   * credential library and credential models, the resulting target serialization should
   * include **only credential libraries and crendentials** and the version.
   * Normally, neither host sets or credential libraries or credentials are not serialized.
   * @override
   * @param {Snapshot} snapshot
   * @return {object}
   */
  serialize(snapshot) {
    let serialized = super.serialize(...arguments);
    const { type, isNew } = snapshot.record;
    const hostSourceIDs = snapshot?.adapterOptions?.hostSetIDs;
    if (hostSourceIDs) {
      serialized = this.serializeWithHostSources(snapshot, hostSourceIDs);
    }
    const brokeredCredentialSourceIDs =
      snapshot?.adapterOptions?.brokeredCredentialSourceIDs;
    const injectedApplicationCredentialSourceIDs =
      snapshot?.adapterOptions?.injectedApplicationCredentialSourceIDs;

    if (brokeredCredentialSourceIDs) {
      serialized = this.serializeWithBrokeredCredentialSources(
        snapshot,
        brokeredCredentialSourceIDs,
      );
    }
    if (injectedApplicationCredentialSourceIDs) {
      serialized = this.serializeWithInjectedApplicationCredentialSources(
        snapshot,
        injectedApplicationCredentialSourceIDs,
      );
    }

    if (isNew && serialized?.with_aliases) {
      // API expects scope id along with every alias value
      serialized.with_aliases = serialized.with_aliases.map((item) => ({
        ...item,
        scope_id: 'global',
      }));
    } else {
      // This field can't be updated, it is used only during creation time
      delete serialized.with_aliases;
    }
    // Delete session recording related fields from non-SSH targets
    if (type !== TYPE_TARGET_SSH) {
      delete serialized?.attributes?.storage_bucket_id;
      delete serialized?.attributes?.enable_session_recording;
    }
    // A target that stops recording keeps its storage bucket, and the API
    // refuses a bucket sent for a target that does not record.
    if (
      !serialized?.attributes?.enable_session_recording &&
      serialized?.attributes?.storage_bucket_id
    ) {
      delete serialized.attributes.storage_bucket_id;
    }
    // The API accepts TLS trust fields on these target types only
    const typesWithTLSTrust = [
      TYPE_TARGET_KUBERNETES,
      TYPE_TARGET_HTTP,
      TYPE_TARGET_POSTGRES,
      TYPE_TARGET_MYSQL,
      TYPE_TARGET_MONGODB,
      TYPE_TARGET_MSSQL,
      TYPE_TARGET_REDIS,
    ];
    if (!typesWithTLSTrust.includes(type)) {
      delete serialized?.attributes?.ca_certificate;
      delete serialized?.attributes?.tls_server_name;
    }
    if (type !== TYPE_TARGET_HTTP) {
      delete serialized?.attributes?.scheme;
    } else if (serialized?.attributes?.scheme === 'http') {
      // The API refuses TLS trust fields when the scheme is http. A null
      // removes a stored value.
      serialized.attributes.ca_certificate = null;
      serialized.attributes.tls_server_name = null;
    }
    this.serializeHostKeyPolicy(snapshot, serialized);
    this.serializeRequireModerator(snapshot, serialized);
    this.serializeMfaMaxAge(snapshot, serialized);
    return serialized;
  }

  /**
   * Every target type takes `mfa_max_age_seconds`. `null` is sent only when
   * the user removed the requirement. A value that is not a whole number is
   * sent as typed, so that the API refuses it.
   * @param {Snapshot} snapshot
   * @param {object} serialized
   */
  serializeMfaMaxAge(snapshot, serialized) {
    const key = 'mfa_max_age_seconds';
    if (!serialized || !(key in serialized)) return;
    const value = String(serialized[key] ?? '').trim();
    if (value === '' || Number(value) === 0) {
      const removed =
        !snapshot.record.isNew && snapshot.changedAttributes()[key];
      if (removed) serialized[key] = null;
      else delete serialized[key];
    } else if (/^\d+$/.test(value)) {
      serialized[key] = Number(value);
    }
  }

  /**
   * The API accepts `require_moderator` on ssh targets that record sessions.
   * `false` is sent only when the user removed the requirement.
   * @param {Snapshot} snapshot
   * @param {object} serialized
   */
  serializeRequireModerator(snapshot, serialized) {
    const attributes = serialized?.attributes;
    if (!attributes || !('require_moderator' in attributes)) return;
    if (snapshot.record.type !== TYPE_TARGET_SSH) {
      delete attributes.require_moderator;
    } else if (!attributes.require_moderator) {
      if (!snapshot.changedAttributes().require_moderator) {
        delete attributes.require_moderator;
      }
    }
  }

  /**
   * The API accepts a host key policy on ssh targets only. An empty list is
   * sent, as `null`, only when the user cleared it.
   * @param {Snapshot} snapshot
   * @param {object} serialized
   */
  serializeHostKeyPolicy(snapshot, serialized) {
    const { type, isNew } = snapshot.record;
    const attributes = serialized?.attributes;
    const changed = snapshot.changedAttributes();
    ['host_key_policy_keys', 'host_key_policy_cas'].forEach((key) => {
      if (!attributes || !(key in attributes)) return;
      if (type !== TYPE_TARGET_SSH) {
        delete attributes[key];
      } else if (!attributes[key]?.length) {
        if (!isNew && changed[key]) attributes[key] = null;
        else delete attributes[key];
      }
    });
  }

  /**
   * Returns a payload containing only version and an array of passed IDs,
   * rather than existing instances on the model.
   * @param {Snapshot} snapshot
   * @param {[string]} hostSetIDs
   * @return {object}
   */
  serializeWithHostSources(snapshot, hostSourceIDs) {
    return {
      version: snapshot.attr('version'),
      host_source_ids: hostSourceIDs,
    };
  }

  /**
   * Returns a payload containing only version and an array of passed IDs,
   * rather than existing instances on the model.
   * @param {Snapshot} snapshot
   * @param {[string]} brokered_credential_source_ids
   * @return {object}
   */
  serializeWithBrokeredCredentialSources(
    snapshot,
    brokered_credential_source_ids,
  ) {
    return {
      version: snapshot.attr('version'),
      brokered_credential_source_ids,
    };
  }

  /**
   * Returns a payload containing only version and an array of passed IDs,
   * rather than existing instances on the model.
   * @param {Snapshot} snapshot
   * @param {[string]} injected_application_credential_source_ids
   * @return {object}
   */
  serializeWithInjectedApplicationCredentialSources(
    snapshot,
    injected_application_credential_source_ids,
  ) {
    return {
      version: snapshot.attr('version'),
      injected_application_credential_source_ids,
    };
  }

  /**
   * Returns a payload containing only version and storage bucket id,
   * rather than existing instances on the model.
   * @param {Snapshot} snapshot
   * @returns {object}
   */
  serializeWithStorageBucket(snapshot) {
    return {
      version: snapshot.attr('version'),
      storage_bucket_id: snapshot?.attr('storage_bucket_id'),
    };
  }

  normalize(typeClass, hash, ...rest) {
    const normalizedHash = structuredClone(hash);
    const normalized = super.normalize(typeClass, normalizedHash, ...rest);
    // Ember data retains the previous entry in the array attr when the updated attr becomes undefined/empty.
    // So, we explicitly set the attr to an empty array if the updated attribute is undefined from the API

    if (!normalized.data.attributes.aliases) {
      normalized.data.attributes.aliases = [];
    }
    // And to a second factor requirement the user removed
    normalized.data.attributes.mfa_max_age_seconds ??= null;
    // The same applies to a host key policy the user cleared
    if (normalized.data.attributes.type === TYPE_TARGET_SSH) {
      normalized.data.attributes.host_key_policy_keys ??= [];
      normalized.data.attributes.host_key_policy_cas ??= [];
      // The API leaves it out when no moderator is required
      normalized.data.attributes.require_moderator ??= false;
    }

    return normalized;
  }
}
