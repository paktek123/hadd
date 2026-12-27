# Where the hadd web UI source lives

Tracking: #670. Status: decided by the owner on 2026-12-27: option B, in the
directory `hadd-ui/`. The facts and options below describe the state before
that. Release workflows in `.github/` still fetch the upstream UI, and changing
them needs a person. Upstream names and logos must be replaced before the first
release built from `hadd-ui/`.

## Facts

- The `hadd` binary embeds the admin UI that `scripts/build-ui.sh` builds from
  `https://github.com/hashicorp/boundary-ui`, at the commit on the first line of
  `internal/ui/VERSION` (`2766be2c2e941020878f837af6188eb500579e31`).
- This repository holds no UI source.
- The `LICENSE` at that commit is the Business Source License 1.1, licensor
  HashiCorp, Inc. Its `package.json` also says `BUSL-1.1`.
- That license allows production use under an additional use grant that excludes
  offering a product that competes with the licensor's paid products. It changes
  to MPL 2.0 four years after each version is published. Every copy, changed or
  not, must display the license.

This is a reading of the license files, not legal advice.

## What follows from the license

The UI may be copied and changed on the same terms as the rest of the upstream
code in hadd. Copied files keep their headers and license. The MIT license of
this repository does not apply to them.

## Options

| Option | For | Against |
|---|---|---|
| A. A separate repository `hadd-ui`, a copy of `boundary-ui` at the pinned commit | Keeps the history, keeps Node tooling and BUSL files out of this repository, and the build changes in one place | Two repositories to release |
| B. A `ui/` directory in this repository | One pull request can change API and UI | A large import, a second toolchain in CI, and mixed licensing is harder to see |
| C. A new UI written from scratch | MIT license, and design A needs much rework anyway | By far the most work, and nothing usable for a long time |

## Recommendation

Option A. `internal/ui/VERSION` stays the single pin and `UI_REPO` in
`scripts/build-ui.sh` points at the new repository. New files written from
scratch for hadd carry the MIT header. Changed upstream files do not.

Before the first release from the copy: replace upstream names, logos and other
trademarks, which the license does not grant.

## Needed from a person

1. Choose an option.
2. For A or B: create the repository or approve the import. Changes to
   `scripts/build-ui.sh` and CI need a human to merge.
