/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: BUSL-1.1
 */

import Component from '@glimmer/component';
import { tracked } from '@glimmer/tracking';
import { service } from '@ember/service';
import { action } from '@ember/object';
import { TrackedArray } from 'tracked-built-ins';
import Tag from '../tag';
import { RELEASE_KEYS } from 'admin/utils/release-keys';

export default class FormWorkerCreateWorkerLedComponent extends Component {
  // =services
  @service features;
  @service('browser/window') window;

  // =attributes
  @tracked generatedWorkerAuthToken;
  @tracked clusterID = this.clusterIDFromURL;
  @tracked ipAddress;
  @tracked configFilePath;
  @tracked initialUpstreams;
  @tracked workerTags = new TrackedArray([]);
  @tracked enableRecordingStoragePath = false;
  @tracked recording_storage_path = '';

  get clusterIDFromURL() {
    const hostname = this.window?.location?.hostname;

    // Match against a guid with either the prod, int, or dev hcp domain
    const clusterIDMatcher =
      /^(?<clusterID>[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\.boundary\.(?:hashicorp\.cloud|hcp\.to|hcp\.dev)$/;

    // Return the cluster ID otherwise return null if it doesn't match
    return hostname?.match(clusterIDMatcher)?.groups?.clusterID;
  }

  // =properties
  /**
   * Returns directory creation text for `<Rose::CodeEditor>`.
   * @type {string}
   */
  get createConfigText() {
    return `mkdir ${this.configFilePath || '<path>'}/ ;
touch ${this.configFilePath || '<path>'}/pki-worker.hcl`;
  }

  get recordingStoragePathText() {
    const path = this.recording_storage_path || '<recording_storage_path>';
    return this.features.isEnabled('ssh-session-recording') &&
      this.enableRecordingStoragePath
      ? `\n  recording_storage_path = "${path}"`
      : '';
  }

  /**
   * Returns config creation text for `<Rose::CodeEditor>`. The user will see
   * different outputs based on if they are using `hcp` or `oss` binaries.
   * @type {string}
   */
  get workerConfigText() {
    const clusterText = `hcp_boundary_cluster_id = "${
      this.clusterID || '<config_id>'
    }"`;

    const tagsText = `tags {
    ${
      this.workerTags.length
        ? this.getTagConfigString()
        : 'key = ["<tag1>", "<tag2>"]'
    }
  }`;

    const upstreamText = `
  initial_upstreams = [${
    this.initialUpstreams
      ? this.convertCommaSeparatedValuesToArray(this.initialUpstreams)
      : '"<upstream1>", "</upstream2>", "<upstream3>"'
  }]`;

    const listenerText = `listener "tcp" {
  address = "0.0.0.0:9202"
  purpose = "proxy"
}`;

    const workerText = `
worker {
  public_addr = "${this.ipAddress || '<public_ip_address>'}"
  auth_storage_path = "${this.configFilePath || '<path>'}/worker1"
  ${
    this.features.isEnabled('byow-pki-hcp-cluster-id')
      ? `${tagsText}`
      : `${tagsText}${upstreamText}`
  }${this.recordingStoragePathText}
}`;

    if (this.features.isEnabled('byow-pki-hcp-cluster-id')) {
      return `${clusterText}

${listenerText}
        ${workerText}`;
    } else {
      return `${listenerText}
        ${workerText}`;
    }
  }

  /**
   * Returns the commands which download the latest hadd release, verify its
   * signature and checksum, and start the worker, for `<Rose::CodeEditor>`.
   * @type {string}
   */
  get installBoundaryText() {
    const configPath = this.configFilePath || '<path>';
    const writeKey = (slot) =>
      `printf '%s\\n' '-----BEGIN PUBLIC KEY-----' '${RELEASE_KEYS[slot]}' '-----END PUBLIC KEY-----' > ${slot}.pub`;
    const verify = (slot) =>
      `openssl pkeyutl -verify -rawin -pubin -inkey ${slot}.pub -in SHA256SUMS -sigfile SHA256SUMS.sig`;

    // Chained with && so that nothing runs after a failed step. Downloads go to
    // an empty directory, and only the archive named in the signed checksums is
    // checked and unpacked.
    return `sudo apt-get update && sudo apt-get install -y curl jq openssl unzip &&
dir="$(mktemp -d)" &&
( cd "$dir" &&
urls="$(curl -fsSL https://api.github.com/repos/paktek123/hadd/releases/latest \\
  | jq -er '.assets[].browser_download_url | select(endswith("_linux_amd64.zip") or endswith("/SHA256SUMS") or endswith("/SHA256SUMS.sig"))')" &&
echo "$urls" | xargs -n 1 curl -fsSLO &&
${writeKey('current')} &&
${writeKey('spare')} &&
{ ${verify('current')} ||
  ${verify('spare')}; } &&
zip="$(awk '$2 ~ /^hadd_[0-9.]+_linux_amd64\\.zip$/ { print $2 }' SHA256SUMS)" &&
[ -n "$zip" ] &&
grep -F "  $zip" SHA256SUMS | sha256sum --check - &&
unzip -o "$zip" hadd -d "$OLDPWD" ) &&
./hadd server -config="${configPath}/pki-worker.hcl"`;
  }

  /**
   * Returns `shell` configuration object for `<Rose::CodeEditor>`.
   * @type {Object}
   */
  get shellCodeEditor() {
    return {
      mode: 'shell',
      readOnly: true,
      lineNumbers: false,
      cursorBlinkRate: -1,
      styleActiveLine: false,
    };
  }

  /**
   * Returns `hcl` configuration object for `<Rose::CodeEditor>`.
   * @type {Object}
   */
  get hclCodeEditor() {
    return {
      mode: 'hcl',
      readOnly: true,
      cursorBlinkRate: -1,
      styleActiveLine: false,
    };
  }

  //=methods

  convertCommaSeparatedValuesToArray(input) {
    return input
      .split(',')
      .filter((value) => value.trim())
      .map((value) => `"${value?.trim()}"`)
      .join(', ');
  }

  getTagConfigString() {
    return this.workerTags
      .map(
        (tag) =>
          `${tag.key} = [${this.convertCommaSeparatedValuesToArray(
            tag.value,
          )}]`,
      )
      .join('\n    ');
  }

  @action
  addWorkerTag(e) {
    this.workerTags.push(new Tag(e.key, e.value));
  }

  @action
  removeWorkerTagByIndex(index) {
    this.workerTags.splice(index, 1);
  }

  @action
  toggleEnableRecordingStoragePath() {
    this.enableRecordingStoragePath = !this.enableRecordingStoragePath;
  }
}
