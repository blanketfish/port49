# Releasing port49

Only a maintainer cuts a release.

A release is a `v*` tag on a commit that is on `main`. The `release` workflow
(`.github/workflows/release.yml`) does the rest: it checks the tag against every version file, builds
the packages, image, chart, Python package and Galaxy collection, and publishes each from a job that
only downloads. The GitHub release stays a draft until every publisher has finished.

Nothing publishes until a tag is pushed. Do the one-time setup below first; it is what makes a tag
without approval harmless.

## Versioning

port49 uses SemVer. `v0.1.0` is the beta. In 0.x, configuration may break between releases, and every
such change gets a loud release note. `1.0.0` is the compatibility promise. There is one version across
every artifact (packages, image, chart, Python package, Galaxy collection), and bumps come from
Conventional Commits. Tags are pushed by hand and carry no pre-release suffix unless it maps to a valid
PEP 440 version. The docs site states the same on its Versions page.

## One-time setup, before the first tag

1. **PyPI trusted publisher.** Project `port49`, repository `blanketfish/port49`, workflow
   `release.yml`, environment `pypi`.
2. **Environments** (Settings, Environments):
   - `release` (the goreleaser, image and chart jobs): the maintainer as the **required reviewer**, so
     no tag publishes without approval.
   - `pypi` and `galaxy`: created beside it.
   - Each of `release`, `pypi` and `galaxy`: deployment branches and tags restricted to the **`v*`
     tag pattern**.
3. **`GALAXY_API_KEY`** is an **environment secret on `galaxy` only**: never a repository or
   organization secret, so no other job can read it.
4. **Tag ruleset.** A repository ruleset protecting `v*` tags (restrict creation, updates and
   deletion to the maintainers). The check on the install pages rests on it: it accepts a build only from the
   release's tag. Beside it, turn on **immutable releases** (Settings, General, Releases), so that a published
   release's files and tag stay as they are.
5. **Fork pull-request workflows.** Settings, Actions, General, "Fork pull request workflows from
   outside collaborators": **Require approval for all outside collaborators**.
6. **Public packages.** When the repository goes public, make the GHCR package `port49` and the
   chart package public.
7. **Docs site.** Settings, Pages, source **Deploy from a branch**: `gh-pages`, folder `/ (root)`.
   `docs.yml` runs [mike](https://github.com/jimporter/mike), which keeps one built
   copy of the site per version on that branch, and GitHub's own `pages-build-deployment` publishes
   it: there is no `github-pages` environment and no Pages token. The deploy is two jobs, and only
   on a public repository. The docs toolchain runs in the `deploy` job, which has no write token
   (`contents: read`): it fetches `gh-pages` and then the tags, decides the version and aliases
   itself, builds with mike, commits locally and uploads the branch as a git bundle. The `push-pages`
   job runs only git on a verified bundle: it has no checkout and runs no repository code, and it
   pushes `gh-pages`, never forced. Outside `release.yml`, the `push-pages` job is the only workflow job with
   `contents: write`. A `main` run deploys only if its commit is still the tip of `main`: when two
   merges land close together, the older run either decides there is nothing to publish
   ("a newer main push deploys") or, if its push is rejected after the newer run's, ends green with
   "superseded by a newer main push; nothing to do". Either way the newer run deploys. Any other
   rejected push (a tag's, or the newest `main` run's losing to a tag's) fails red with
   "another deploy moved gh-pages; re-run all jobs of this run": re-run all jobs, not just the failed
   one, which would push the same stale bundle. A re-run is safe for both refs: a tag re-run deploys
   only the highest patch of its line, and a `main` re-run deploys nothing once a newer `main` commit
   exists. There is no automatic retry. Keep the `main` ruleset off `gh-pages`, or the bot's push is
   refused. The deploy also commits a root `404.html` that
   sends an old `/port49/<page>` link to `/port49/latest/<page>`, and a root `llms.txt` copied from
   `latest`.
8. **Required check.** Add `docs` (the build job in `docs.yml`, named `docs`) to the required
   status checks of the `main` ruleset. What deploys: every push to `main` replaces `/dev/`; a final
   `vX.Y.Z` tag on `main` replaces `/X.Y/` if it is the highest patch of that line, and moves
   `/latest/` (the alias the site root redirects to) if it is also the highest final tag. Only final
   tags that are on `main` count, so a stray tag elsewhere takes nothing. Before the
   first final tag, `/latest/` is an alias of `/dev/`. A lower patch pushed late deploys nothing.
9. **Link check.** At go-public, run one external link check over the built site (for example
   `lychee` on `site/`) and fix what it finds.

## Each release

1. Set the same version in `clients/python/pyproject.toml`, the collection's `galaxy.yml`, and the chart
   and app versions; `go run ./tests/ci/cmd/versioncheck -tag vX.Y.Z` must pass.
   If this release has a new platform set, write its number and its line from `port49 platform list` in the release
   notes, and link to "Move to a newer platform set". A released set is never changed or removed.
2. Write the release's text in `packaging/release-notes/vX.Y.Z.md`: what is new, and every change of the configuration that breaks an
   older one, with what to do. A test needs the file for the version in the tree.
3. Check Yubico's attestation certificates. The packages and image carry
   `packaging/yubico/yubico-piv-attestation-roots.pem`, and a test pins each certificate by its SHA-256.
   The release workflow runs `make yubico-roots-check`, which fetches the three Yubico files named in the
   roots file's `# Source:` comments and fails when the set differs, when a certificate in them is neither
   PIV nor plainly another Yubico product's, or when Yubico's site cannot be reached (run the release
   again later). It names every certificate it leaves out. It cannot see a new root that Yubico
   publishes in a new file, so read `https://developers.yubico.com/PIV/Introduction/PIV_attestation.html`
   before each release and add any new file as a `# Source:` line.
   If it reports a change:
   1. Run `make yubico-roots-update`. It rewrites the file with the new certificates and still exits 1.
   2. Check each new certificate yourself. Yubico publishes no fingerprints, and
      `https://developers.yubico.com/PKI/` itself returns 404, so there is nothing to compare a hash
      against. Download the file again over HTTPS, read Yubico's description at
      `https://developers.yubico.com/PIV/Introduction/PIV_attestation.html`, and run
      `openssl verify -CAfile <a root already in the file> -untrusted <intermediates> <new certificate>`
      to confirm each new intermediate verifies under a root that is already pinned. A new root needs
      the same care and a decision from the owner.
   3. Add each new fingerprint to `pinnedYubicoRoots` in `internal/pivattest/yubicoroots_test.go` (and
      drop any that are gone), then merge that before tagging.
4. Move the pinned images to their current versions. The image job pins its builder, `moby/buildkit`, and its SBOM
   scanner, `docker/buildkit-syft-scanner`, by digest in `release.yml`. `docker buildx imagetools inspect <image>:<version>`
   prints the digest of a version. The base images in `Dockerfile` are pinned in the same way.
5. Merge to `main`. The tag must be on `main`; the workflow refuses it otherwise.
6. The maintainer pushes the tag; nobody else, and no automation, does. The maintainer approves the `release` environment when the run asks.
7. Check the draft release's assets and provenance attestations, then let the last job publish it.
