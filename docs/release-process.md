# hadd release process

Releases are small, regular and mostly automatic, with a human approving each one by
merging a release pull request.

## When a release happens

Two counters run since the previous release, and each has its own tracker issue:

* **3 major changes** make a **major release**: the minor number goes up, for example
  `0.22.0` to `0.23.0`. This is counted in the issue `Release tracker: major`.
* **5 minor changes or bug fixes** make a **minor release**: the patch number goes up, for
  example `0.22.0` to `0.22.1`. This is counted in the issue `Release tracker: minor`.

If both thresholds are met, the major release is made. A release always ships everything on
`main` at that moment, because individual changes cannot be picked out, so a minor release
can contain one or two major changes that had not yet reached 3. They are listed under
"Major changes" in the changelog. Every release resets both counters.

Each tracker counts only its own kind: `Release tracker: major` counts only major changes and
`Release tracker: minor` counts only minor changes and bug fixes. A change is in exactly one class, so a
major change never adds to the minor count, and a minor change never adds to the major count.

Pull requests are classified by reading what they actually change, not what they say about
themselves:

| Class | What counts |
|---|---|
| **Major** | A user-visible capability that works end to end on `main`: a new target type that can be created and used, a new auth method, a new CLI command, a security control that is now enforced end to end, a previously rejected setting that is now supported, or the pull request that wires up and enables a feature built in earlier pieces. |
| **Minor** | A user-visible improvement, a bug fix, a hardening change that alters behaviour, a new option or flag, an API addition, performance work, or documentation for behaviour that already shipped. |
| **Not counted** | Design RFCs and documentation about features that have not shipped, internal groundwork that nothing calls yet, CI, test-only and refactoring changes, and release pull requests. |

Groundwork that is not wired up does not count until the pull request that enables it merges.

## Version numbers

Semantic versioning, while the project is below 1.0:

| Release | Trigger | Example |
|---|---|---|
| Major release | 3 major changes | `0.22.0` to `0.23.0` |
| Minor release | 5 minor changes or bug fixes (and fewer than 3 major) | `0.22.0` to `0.22.1` |

The next version is computed from the highest of the latest `v*` release tag,
`version/VERSION` and the newest released section in `CHANGELOG.md`.

## How it works

1. The **release manager routine** reads the pull requests merged since the last release,
   classifies them and keeps the two tracker issues up to date: `Release tracker: major`
   (count out of 3, version it would produce) and `Release tracker: minor` (count out of 5,
   version it would produce).
2. When a threshold is met (the major one first) it opens a pull request `Release vX.Y.Z` from the branch
   `claude/release-vX.Y.Z`. That pull request only changes:
   * `version/VERSION` to `X.Y.Z`,
   * `version` and `appVersion` in `deploy/helm/hadd/Chart.yaml` to `X.Y.Z`, by
     running `scripts/sync-chart-version.sh`, and
   * `CHANGELOG.md`: the `Unreleased (hadd)` section becomes
     `## X.Y.Z (YYYY/MM/DD)`, grouped into major and minor changes, and a fresh empty
     `Unreleased` section is added above it.

   Only one release pull request is open at a time. If a minor release pull request is
   open and the major threshold is then reached, the routine changes that pull request in
   place to the major version instead of opening a second one.
3. The normal code and security reviews and CI run on that pull request.
4. **A human merges it.** That merge is the approval to publish.
5. The `release` workflow (`.github/workflows/release.yml`) runs because `version/VERSION`
   changed on `main`. It checks that the version is valid, that the changelog has a section
   for it and that the release does not exist yet, builds binaries for
   linux/amd64, linux/arm64, darwin/amd64, darwin/arm64 and windows/amd64, each with the web
   UI built from `hadd-ui/`, writes
   `SHA256SUMS`, signs it, and creates the GitHub release and tag `vX.Y.Z` with the
   changelog section as the release notes. The publish job waits for the owner to approve
   it (see [Signing](#signing)).

## Deployment files

The Helm chart carries the hadd version it was released with. A Go test,
`internal/tests/deploy`, fails when the chart and `version/VERSION` differ. CI
tests only the packages whose Go files a pull request changes, so a release pull
request does not run it: the full test run on `main` does.

## Container image

After the `release` workflow publishes a release, it calls
`.github/workflows/publish-image.yml`, which pushes
`ghcr.io/paktek123/hadd:X.Y.Z` for `linux/amd64` and `linux/arm64`. There is no
`latest` tag.

The image holds the release's own binaries, web UI included: the workflow
downloads them, checks the signature of `SHA256SUMS` against `release-keys/` and
the archives against `SHA256SUMS`, and fails if either check fails. It uses only
the workflow's `GITHUB_TOKEN`, and never runs for a pull request. Running it
again for a release replaces that tag.

The image has no configuration file, so it needs one mounted and passed with
`-config`. It also needs the `IPC_LOCK` capability.

To publish the image of an existing signed release, run `publish-image` from the
Actions tab, from `main`, with the release tag.

Set this up once, after the first image is published: in the package's settings
on GitHub, make `hadd` public, and check that the `hadd` repository has write
access to it under "Manage Actions access".

The chart still requires `image.tag`, and the manifests and Compose file name an
image that you build.

## Manual runs

`release` can be started by hand from the Actions tab. With `dry_run` (the default for manual
runs) it builds and packages everything but does not create a release, which is the safe way
to check the pipeline. A dry run does not sign, so it needs neither the signing key nor an
approval.

## Signing

Each release carries `SHA256SUMS.sig`, an Ed25519 signature over `SHA256SUMS`, which lists
the digest of every archive. Releases published before signing was added have no signature.

The public keys are committed as `release-keys/hadd-release-current.pub` and
`release-keys/hadd-release-spare.pub`. The publish job fails unless the signature verifies
with one of them.

Set this up once, before the first signed release:

1. Create a GitHub environment named `release`. Limit its deployment branches to `main`
   and add the owner as a required reviewer. Do this before the workflow first runs:
   GitHub creates a missing environment with no protection.
2. On a trusted machine, generate a current and a spare key pair with OpenSSL 3.0 or later:

   ```shell
   openssl genpkey -algorithm ed25519 -out hadd-release.key
   openssl pkey -in hadd-release.key -pubout -out hadd-release.pub
   ```

3. Add the current private key, the whole PEM file, as the environment secret
   `RELEASE_SIGNING_KEY`. Do not add it as a repository secret. Keep both private keys
   offline, and commit only the public keys, in `release-keys/`.

Without the secret, or with a key that is not committed, the publish job fails and nothing
is released. To rotate, replace the secret with the spare private key. A new key must be
committed to `release-keys/`, and to every installer that carries a copy, before it signs a
release.

To verify a download by hand, take the public key from a source you trust, not from the
release itself, and run these in the directory that holds the downloaded files:

```shell
openssl pkeyutl -verify -rawin -pubin -inkey hadd-release.pub \
  -in SHA256SUMS -sigfile SHA256SUMS.sig &&
sha256sum --check --ignore-missing SHA256SUMS
```

The signature covers file names, which include the version. It does not show that a release
is the latest one.

## Changing the rules

The thresholds (3 major, 5 minor), the version bumps and the classification above are
enforced by the release manager routine's prompt. Change them there and update this
document. If the two disagree, the routine's prompt is what runs.
