/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: BUSL-1.1
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const unzipper = require('unzipper');
const { isMac, isWindows, isLinux } = require('../src/helpers/platform.js');

const artifactDestination = path.resolve(__dirname, '..', 'cli');

const downloadArtifact = (version) => {
  const archivePlatform = {};
  if (isMac()) {
    archivePlatform.name = 'darwin';
    let arch = os.arch();
    // Map x64 to amd64 cli artifact
    if (arch.match(/(x64)/i)) arch = 'amd64';
    archivePlatform.arch = arch;
  }

  if (isWindows()) {
    archivePlatform.name = 'windows';
    archivePlatform.arch = 'amd64';
  }

  if (isLinux()) {
    let arch = os.arch();
    // Map x64 to amd64 cli artifact
    if (arch.match(/(x64)/i)) arch = 'amd64';
    archivePlatform.name = os.platform();
    archivePlatform.arch = arch;
  }

  console.log(
    `Download cli for platform: ${archivePlatform.name} arch: ${archivePlatform.arch}`,
  );

  const archiveName = `hadd_${version}_${archivePlatform.name}_${archivePlatform.arch}.zip`;
  return fetchVerified(version, archiveName);
};

const releaseUrl = 'https://github.com/paktek123/hadd/releases/download';

const download = async (url) => {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`Could not access artifact url: ${url}.`);
  return Buffer.from(await response.arrayBuffer());
};

// The public keys, current and spare, which sign hadd releases.
const releaseKeys = () =>
  ['current', 'spare'].map((slot) =>
    fs.readFileSync(
      path.resolve(
        __dirname,
        '../../../../../release-keys',
        `hadd-release-${slot}.pub`,
      ),
      'utf8',
    ),
  );

const verifyChecksums = (checksums, signature, publicKeys) => {
  const signed = publicKeys.some((pem) =>
    crypto.verify(null, checksums, crypto.createPublicKey(pem), signature),
  );
  if (!signed)
    throw new Error('SHA256SUMS is not signed by a hadd release key.');
};

// Downloads a hadd release archive and fails unless the release's checksums are
// signed by a release key and the archive matches them.
const fetchVerified = async (version, archiveName) => {
  const base = `${releaseUrl}/v${version}`;
  console.log('Download artifact url: ', `${base}/${archiveName}`);

  const checksums = await download(`${base}/SHA256SUMS`);
  const signature = await download(`${base}/SHA256SUMS.sig`);
  verifyChecksums(checksums, signature, releaseKeys());

  const expected = checksums
    .toString('utf8')
    .split('\n')
    .map((line) => line.trim().split(/\s+/))
    .find(([, name]) => name === archiveName)?.[0];
  if (!expected) throw new Error(`No checksum published for ${archiveName}.`);

  const archive = await download(`${base}/${archiveName}`);
  const actual = crypto.createHash('sha256').update(archive).digest('hex');
  if (actual !== expected)
    throw new Error(`Checksum mismatch for ${archiveName}.`);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hadd-artifact-'));
  console.log('Create tmp artifact directory: ', tmpDir);
  const artifactPath = path.join(tmpDir, archiveName);
  await fs.promises.writeFile(artifactPath, archive);
  return artifactPath;
};

const extract = async (artifactPath, destination) => {
  if (!fs.existsSync(destination)) fs.mkdirSync(destination);
  const directory = await unzipper.Open.file(artifactPath);

  return Promise.all(
    directory.files.map((file) => {
      return new Promise((resolve, reject) => {
        file
          .stream()
          .pipe(
            fs.createWriteStream(path.join(destination, file.path), {
              // Creating a new file stream sets the permission bits on the file
              // to node's default. We need to set the permission bits ourselves.
              // We could just force the mode to 0o755, but we can also just convert it.
              // This should also work on windows as the permission bits will still be set
              // correctly but they just won't have any effect.
              // Taken from here: https://github.com/thejoshwolfe/yauzl/issues/101#issuecomment-448073570
              mode: file.externalFileAttributes >>> 16,
            }),
          )
          .on('error', reject)
          .on('finish', resolve);
      });
    }),
  );
};

module.exports = {
  setup: async () => {
    if (process.env.SETUP_CLI === 'true') {
      try {
        const artifactVersion = await fs.promises.readFile(
          path.resolve(__dirname, 'cli', 'VERSION'),
          'utf8',
        );
        const artifactPath = await downloadArtifact(artifactVersion.trim());
        await extract(artifactPath, artifactDestination);
      } catch (e) {
        console.error('ERROR: Failed setting up CLI.', e);
        process.exit(1);
      }
    } else {
      console.warn('WARNING: Bypassing cli setup');
    }
  },
};
