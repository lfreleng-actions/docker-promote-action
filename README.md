<!--
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
-->

# 🐳 Docker Promote Action

<!-- prettier-ignore-start -->
<!-- markdownlint-disable-next-line MD013 -->
[![Linux Foundation](https://img.shields.io/badge/Linux-Foundation-blue)](https://linuxfoundation.org/) [![Source Code](https://img.shields.io/badge/GitHub-100000?logo=github&logoColor=white&color=blue)](https://github.com/lfreleng-actions/docker-promote-action) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/lfreleng-actions/docker-promote-action/badge)](https://scorecard.dev/viewer/?uri=github.com/lfreleng-actions/docker-promote-action)
<!-- prettier-ignore-end -->

Promotes staged container images to a release registry without
rebuilding them. Each staged `<pull_registry>/<name>:<version>` copies
to `<push_registry>/<name>:<release_tag>` registry-side, manifest for
manifest, so a multi-architecture manifest list keeps its digest.

## docker-promote-action

The [docker-workflows] merge lane promotes the images a container
release file names. Until now it ran `crane` inline
([docker-workflows#30]); this action replaces that step, with input
names matching the lane's so the swap is one for one. Compared with
the inline step it:

- **checks everything before writing anything.** The action reads every
  staged image and every release tag first. A missing staged image fails
  the run with nothing published, where the inline loop had already
  released the images listed before it.
- **skips releases already made.** A release tag already holding the
  staged digest reports `skipped`, as the Jenkins container release
  job does on a re-run. A release file whose staged version is the
  release tag on the release registry skips the same way, with a
  notice.
- **refuses to change a release tag.** A release tag holding a
  different digest fails the run; the inline `crane copy` replaced it
  without warning.
- **copies by digest.** The source copies by the digest the check
  resolved, and the action reads back the destination digest to compare.
- **reports digests for signing.** The `promoted` output lists each
  image and the digest the registry holds.
- **adds a verify mode that never writes**, so a verify lane can catch a
  release file naming an image that was never staged before the file
  merges.
- **never moves `latest` back to a lower release.** A patch on an older
  line (1.2.5 after 2.0.0) leaves `latest` on 2.0.0, unless
  `latest_policy: always` (see [Latest policy](#latest-policy)). A
  `latest` mode applies the same rule to images another tool has
  already pushed.
- **checks registry inputs on their own.** A `validate` mode checks
  registry bases against the same rule and reports their login
  endpoints without contacting any registry, so a lane can fail fast.
- **resolves the image namespace.** A `namespace` mode applies the
  lanes' namespace rule in tested code, without contacting any
  registry (see
  [Resolving the image namespace](#resolving-the-image-namespace)).

## Usage Example

<!-- markdownlint-disable MD046 -->

```yaml
jobs:
  release-publish:
    needs: check-release
    steps:
      - id: promote
        uses: lfreleng-actions/docker-promote-action@<sha>  # vX.Y.Z
        with:
          containers_json: ${{ needs.check-release.outputs.containers_json }}
          release_tag: ${{ needs.check-release.outputs.version }}
          pull_registry: >-
            ${{ needs.check-release.outputs.pull_registry
            || inputs.snapshot_registry }}
          push_registry: >-
            ${{ needs.check-release.outputs.push_registry
            || inputs.release_registry }}
          push_latest: ${{ inputs.push_latest }}
          dry_run: ${{ inputs.dry_run }}
          registry_user: ${{ steps.publish-params.outputs.registry_user }}
          registry_password: ${{ steps.load-credential.outputs.credential }}
      # steps.promote.outputs.promoted:
      # [{"name":..., "image":..., "digest":..., "status":"promoted"}, ...]
```

### Verify a release file before it merges

```yaml
- uses: lfreleng-actions/docker-promote-action@<sha>  # vX.Y.Z
  with:
    mode: verify
    containers_json: ${{ steps.detect.outputs.containers_json }}
    release_tag: ${{ steps.detect.outputs.version }}
    pull_registry: nexus3.onap.org:10003
    push_registry: nexus3.onap.org:10002
```

### Move latest for images already pushed

A lane that builds and pushes the release tag in one job, such as
docker-workflows' build-test-release, passes the build job's `pushed`
output as is. `release_tag` must be the tag the images carry: the
version without its leading `v`, with `+` written as `_`.

```yaml
- id: image-tag
  shell: bash
  env:
    TAG: ${{ needs.tag-validate.outputs.tag }}
  run: |
    version="${TAG#v}"
    echo "tag=${version//+/_}" >> "$GITHUB_OUTPUT"
- id: latest
  uses: lfreleng-actions/docker-promote-action@<sha>  # vX.Y.Z
  with:
    mode: latest
    images_json: ${{ needs.build.outputs.pushed }}
    release_tag: ${{ steps.image-tag.outputs.tag }}
# steps.latest.outputs.latest_decisions:
# [{"image":..., "move":false, "reason":"older than 2.0.0", ...}, ...]
```

Images on more than one registry host, such as `ghcr.io` and
`docker.io`, need a login each: log in beforehand and leave
`registry_user` empty.

### Check registry inputs first

`mode: validate` checks each non-empty registry base and fails naming
the input and its value; it needs no `release_tag`, and contacts no
registry. Run it first, so a bad base fails the job before any build,
and use its endpoint outputs in place of `${BASE%%/*}`.

```yaml
jobs:
  build:
    steps:
      - id: registries
        uses: lfreleng-actions/docker-promote-action@<sha>  # vX.Y.Z
        with:
          mode: validate
          pull_registry: ${{ inputs.snapshot_registry }}
          push_registry: ${{ inputs.release_registry }}
      - uses: docker/login-action@<sha>  # vX.Y.Z
        with:
          registry: ${{ steps.registries.outputs.push_endpoint }}
          username: ${{ secrets.REGISTRY_USER }}
          password: ${{ secrets.REGISTRY_PASSWORD }}
      # ... build and push
```

The error names the action's input, so a caller mapping its own
inputs (`snapshot_registry` to `pull_registry`) finds the failing one
by the value quoted.

### Resolving the image namespace

`mode: namespace` replaces the lanes' "Resolve image namespace" step.
It sets the `namespace` output and writes `Image namespace (<mode>):
<namespace>` to the step summary. Like `validate`, it needs no
`release_tag`, never downloads crane, logs in or contacts a registry,
and refuses `containers_json`, `images_json`, `pull_registry` and
`push_registry`. It ignores `registry_user` and `registry_password`,
whatever they hold, and reads `namespace` and `repository` as given,
untrimmed, as the lanes' step did.

- `namespace_mode: none`, the default, resolves to an empty namespace.
- `namespace_mode: auto` resolves to the owner part of `repository`,
  lowercased by mapping `A`-`Z` to `a`-`z` alone. Python's
  `str.lower()` would turn some non-ASCII letters, such as the Kelvin
  sign, into ASCII ones and accept an owner the caller never wrote.
- `namespace_mode: manual` resolves to the `namespace` input as given.

The checks run in this order, each failing with an error annotation:
`namespace` set while `namespace_mode` is not `manual`; `manual` with
an empty `namespace`; a resolved namespace outside the repository path
grammar (see [Namespace](#namespace)); and, with `dockerhub_publish:
true`, a namespace that is empty or holds a `/`, since Docker Hub takes
one organisation or user. Any other `namespace_mode`, an explicit empty
one included, fails too.

```yaml
- id: namespace
  uses: lfreleng-actions/docker-promote-action@<sha>  # vX.Y.Z
  with:
    mode: namespace
    namespace_mode: ${{ inputs.namespace_mode }}
    namespace: ${{ inputs.namespace }}
    repository: ${{ github.repository }}
    dockerhub_publish: ${{ inputs.dockerhub_publish }}
# steps.namespace.outputs.namespace: acme
```

<!-- markdownlint-enable MD046 -->

## Inputs

<!-- markdownlint-disable MD013 -->

| Name              | Required                | Default   | Description                                                                                                                                                                                                           |
| ----------------- | ----------------------- | --------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| containers_json   | Promote, verify         |           | JSON array of `{name, version}` objects, as the check-release job emits; names are repository paths below the registry base                                                                                           |
| release_tag       | Promote, verify, latest |           | Tag every image releases under; `latest` refused (see push_latest). Also the version latest_policy compares. Modes `validate` and `namespace` ignore it                                                               |
| pull_registry     | Promote, verify         |           | Registry base staged images come from: `host[:port]` with an optional repository path. Mode `validate` checks it when set                                                                                             |
| push_registry     | Promote, verify         |           | Registry base the release goes to, in the same form. Mode `validate` checks it when set                                                                                                                               |
| namespace         | False                   |           | Repository path between each base and name, on both sides; release-file names are relative to it (see Namespace). Mode `namespace`: the value namespace_mode `manual` resolves to                                     |
| namespace_mode    | False                   | `none`    | Mode `namespace`: `none` (empty), `auto` (the owner of repository, with A-Z lowercased) or `manual` (the namespace input). Other modes refuse all but `none`                                                          |
| repository        | False                   |           | Mode `namespace`: `owner/name`, such as `github.repository`, that `auto` takes the owner from. Other modes refuse it                                                                                                  |
| dockerhub_publish | False                   | `false`   | Mode `namespace`: require one path component, the Docker Hub organisation or user. Other modes refuse `true`                                                                                                          |
| push_latest       | False                   | `false`   | Also point each image's `latest` at its release digest, after every image has released, as latest_policy allows                                                                                                       |
| latest_policy     | False                   | `highest` | `highest`: move `latest` for a release at least the highest already there, never a lower one; `always`: move it regardless, with a warning                                                                            |
| images_json       | Latest                  |           | For mode `latest`: JSON array of `{image, digest}` objects pushed under release_tag; other keys ignored. Repeats collapse if digests agree                                                                            |
| mode              | False                   | `promote` | `promote`; `verify`: read every source and destination, write nothing; `latest`: apply latest_policy to images_json alone; `validate`: check the registry bases alone; `namespace`: resolve the image namespace alone |
| dry_run           | False                   | `false`   | Print the plan without contacting any registry                                                                                                                                                                        |
| on_conflict       | False                   | `fail`    | A release tag holding a different digest: `fail`, or `overwrite` with a warning                                                                                                                                       |
| registry_user     | False                   |           | Username to log in with; empty uses the runner's existing logins                                                                                                                                                      |
| registry_password | False                   |           | Password or token for registry_user                                                                                                                                                                                   |
| install_crane     | False                   | `true`    | Download the pinned crane and check its SHA-256; `false` uses crane from PATH                                                                                                                                         |
| summary           | False                   | `true`    | Write a promotion report to the step summary (mode `namespace`: the namespace resolved)                                                                                                                               |

<!-- markdownlint-enable MD013 -->

## Outputs

<!-- markdownlint-disable MD013 -->

| Name             | Description                                                                                                       |
| ---------------- | ----------------------------------------------------------------------------------------------------------------- |
| promoted         | JSON list, one per container: `{name, source, destination, image, digest, status}`                                |
| promoted_count   | Number of images this run copied                                                                                  |
| skipped_count    | Number of images already released with the same digest                                                            |
| latest           | JSON list of `<image>:latest` references moved (verify and dry runs: that would move)                             |
| latest_decisions | JSON list, one per image when `latest` is in play: `{image, digest, candidate, highest, move, moved, reason}`     |
| pull_endpoint    | Login endpoint (`host[:port]`) of pull_registry; empty for mode `latest` or an empty pull_registry                |
| push_endpoint    | Login endpoint (`host[:port]`) of push_registry; empty for mode `latest` or an empty push_registry                |
| namespace        | Namespace applied: mode `namespace`'s resolved one (empty for `none`); the namespace input for promote and verify |

<!-- markdownlint-enable MD013 -->

A `promoted` entry's `status` is one of:

<!-- markdownlint-disable MD013 -->

| Status     | Meaning                                                                                      |
| ---------- | -------------------------------------------------------------------------------------------- |
| `promoted` | Copied by this run; the release tag now holds `digest`                                       |
| `skipped`  | The release tag already held `digest`: released before                                       |
| `ready`    | `mode: verify`: promotion would copy `digest` (the tag is free, or `on_conflict: overwrite`) |
| `planned`  | `dry_run`: the action read no registry, so `digest` is empty                                 |
| `missing`  | The staged image does not exist                                                              |
| `conflict` | The release tag holds a different digest                                                     |
| `failed`   | A registry read or write failed; the step log and annotations say which                      |
| `pending`  | Not reached: another image's failure stopped the run first                                   |

<!-- markdownlint-enable MD013 -->

`digest` is the staged image's digest as the registry reports it. For
`promoted` and `skipped` entries the release tag holds it too, so
`<image>@<digest>` is the subject to sign.

## Implementation Details

### Phases

1. **Check.** For every container, read the staged digest and the
   release tag's current digest. A missing source, an unreadable
   registry or a conflicting release tag fails the run here, before
   any write, and the action reports every such problem, not merely
   the first.
2. **Copy.** Copy each source as `<repository>@<digest>`, with
   `crane copy --no-clobber`. A staged tag that moves after the check
   cannot change the release, and `--no-clobber` keeps a release tag
   another run writes meanwhile. When `--no-clobber` refuses, the
   action reads the destination again: the same digest means a
   concurrent run released the same bits (`skipped`), anything else is
   a `conflict`. After each copy the action reads back the registry's
   digest for the release tag, which must equal the staged digest. The
   first failure stops the run.
3. **Latest.** Each `latest` moves when, and not before, every image
   has released (promoted or skipped), with `crane tag
   <image>@<digest> latest`, so a failed copy never leaves a
   partially-latest release. The action reads back each `latest` too.
   `latest` moves even when every image is `skipped`: a run that
   copied everything but failed on `latest` leaves a release that a
   re-run completes, and that re-run skips every copy. Whether each
   `latest` moves at all is the [latest policy](#latest-policy)'s
   decision, made in the check phase: the action lists each release
   repository's tags there, so an unreadable tag list fails the run
   before the action writes anything. Right before each move it lists
   the repository again and decides afresh, so a higher release that
   another run published meanwhile keeps `latest`.

`mode: latest` runs the third phase alone. It first checks that each
`<image>:<release_tag>` in `images_json` holds the digest given, then
decides and moves each `latest` by that digest. Entries naming one
repository, in any form that resolves to it (`GHCR.io/org/app` and
`ghcr.io/org/app`, `docker.io/app` and `index.docker.io/library/app`),
collapse to the first when they give one digest, so that repository's
`latest` moves once: a build pushing one image to one repository twice
lists it twice. Two digests for one repository are two `latest`
targets, and the action refuses them.

### Latest policy

With `latest_policy: highest`, the default, an image's `latest` moves
when `release_tag` is at least the highest release version already in
that image's repository, and stays put otherwise
([docker-workflows#115]). Each image compares against its own
repository. Versions compare by [SemVer 2.0.0] precedence, with these
rules for registry tags:

- a tag counts when it parses as SemVer, with or without a leading
  `v`; the rule ignores `latest`, `1.2-STAGING-latest`, signature tags
  and the like
- pre-releases never move `latest` and never count as the highest
- build metadata does not count, in SemVer's `+` form or the `_` form
  Docker tags carry instead: `1.2.3_build.5` equals `1.2.3`
- a release equal to the highest moves `latest`, so a re-run of the
  highest release converges
- a repository holding no release version yet moves `latest`

`latest_policy: always` moves `latest` for any release, as the lane
did, with a warning; use it to point `latest` back on purpose.

Registries offer no way to change a tag on condition that it still
holds what a run last read, so a short window remains between that
final listing and the tag. Callers that may release more than one
version of the same image at once should serialise those runs per
repository, with a workflow `concurrency` group.

The `latest_decisions` output and the step summary record each
image's decision: the candidate, the highest release found, whether
the policy allows the move, whether this run made it, and why. A dry
run reads no registry, so it reports a release as `would move`
unchecked; verify reads the tags and reports the real decision.

### Source and destination the same reference

When an entry's staged version equals the release tag and the pull
and push registry bases resolve the entry to one repository, source
and destination are one reference. Like the Jenkins container release
job, which treats an image already in the release registry under the
release tag as released, the action reports it `skipped` and copies
nothing. It also emits a `::notice::`, and lists the entry in the step
summary, so that a release file naming the release, rather than the
staged build, by mistake is visible. Every mode does this, dry runs
included: the check reads the inputs alone. The status stays `planned`
in a dry run, and verify and promote report `skipped` once the read
confirms the image exists.

The comparison normalises both references first: registry hosts
compare case-insensitively, and the Docker Hub forms `docker.io/app`,
`index.docker.io/app` and `docker.io/library/app` name one
repository. A registry base path is part of the repository, so
`ghcr.io/org` and `ghcr.io` never match each other.

### Absent and unreadable are different

`crane` exits 1 for every failure. A tag counts as absent when the
registry says so, and in no other case: `MANIFEST_UNKNOWN`,
`NAME_UNKNOWN`, or a bare
404. An `UNAUTHORIZED` response, a network error or a server error
fails the run instead. Read as absent, an unauthorised check of a
release tag would let the copy go ahead.

### Registry bases and login endpoints

A *registry base* prefixes image references and may carry a
repository path: `nexus3.onap.org:10002` (Nexus 3 selects the
repository by port) or `acme.jfrog.io/docker-release`
(Artifactory's repository-path method). A *login endpoint* is the
base's `host[:port]` alone, computed as the lanes compute it
(`${BASE%%/*}`): registries authenticate per host, never per path.
Image references use the base; logins use the endpoint, published as
`pull_endpoint` and `push_endpoint` for callers that log in
themselves.

A base's host must be a registry host, with a `.` or `:` or named
`localhost` (see [Namespace](#namespace)), made of DNS labels of at
most 63 characters, each starting and ending with a letter or digit,
or a bracketed IPv6 address, and an optional port of 1 to 5 decimal
digits within 1-65535. A repository path follows the grammar
container names use, and a base never ends with `/`.

`mode: validate` applies this rule alone to each non-empty
`pull_registry` and `push_registry`, refuses the run when both are
empty, and sets both endpoint outputs (empty for an empty base). It
never downloads crane, logs in or reads a registry, so the
docker-workflows lanes can call it as their fail-fast input check.
The GHCR and Docker Hub refusal one lane applies to its release
registry stays in that lane.

### Namespace

`namespace` sits between each registry base and the release-file name
on both sides: `<pull_registry>/<namespace>/<name>:<version>` promotes
to `<push_registry>/<namespace>/<name>:<release_tag>`, and `latest`
likewise. This matches the Jenkins container release job: global-jjb's
`shell/release-job.sh` derives the namespace from the Gerrit host
(`gerrit.onap.org` gives `onap`) and pulls
`$CONTAINER_PULL_REGISTRY/$lfn_umbrella/$name:$version` and pushes
`$CONTAINER_PUSH_REGISTRY/$lfn_umbrella/$name:$VERSION`. Release files
written for that job name containers relative to the namespace:
`so/sdnc-adapter` releases as `onap/so/sdnc-adapter`.

The namespace is a repository path: one or more `/`-separated
components of the grammar container names use, with no leading,
trailing or doubled `/`. It applies to every mode, to the `source`,
`destination` and `image` of each `promoted` entry, to the step
summary, to conflict, skip and same-reference detection, and to the
255-character repository path limit. Each entry's `name` stays as the
release file gives it. Empty, the default, adds no prefix.

The action never strips a prefix. A name that already starts with
`<namespace>/` stays as given, so `onap/app` with namespace `onap`
resolves to `onap/onap/app`, and the action emits a `::notice::` that
the name is probably double-prefixed.

A base must start with a registry host: a `.` or `:` in its first
component, or `localhost`. Anything else, such as `myregistry/team`,
names a Docker Hub namespace to every registry tool, so the action
refuses it.

### Logins

Given `registry_user` and `registry_password`, the action logs in to
each distinct login endpoint (one when both bases share a host) with
`crane auth login --password-stdin`, in a private docker config inside
a temporary directory that the action deletes when the step ends. The
action masks the password first, and it never appears in a command
line. The runner's own
docker config is neither read nor changed: a later step gets no
leftover credential, and an earlier `ghcr.io` login, say, is not
replaced. `crane auth login` does not check credentials, so a wrong
password surfaces as `UNAUTHORIZED` on the first read, before any
write.

Without credentials, crane uses the runner's existing docker logins,
such as `docker/login-action` steps earlier in the job.

The action logs in itself because it alone knows both bases and their
endpoints. The merge lane used to derive the endpoints in two
"Resolve registry username and login endpoint(s)" steps that had
drifted apart, then logged in twice. The release job now needs no more
than the username and the credential; the snapshot job can use the same
derivation, or this action's endpoint outputs.

### crane

The action downloads crane v0.22.1 from the go-containerregistry
release and checks the archive against the SHA-256 recorded in
`scripts/install.py` before running it, for Linux and macOS on x86_64
and arm64. The lane's `imjasonh/setup-crane` installs whichever
release is latest, unverified, and logs in to `ghcr.io` with the job
token. Set `install_crane: false` to use a crane already on PATH.

### Dry run and verify

`dry_run` keeps the lane's behaviour: no crane download, no login, no
registry reads, and the same log lines and step summary. The merge
lane's self-test relies on that, using registry hosts that hold none
of its images. The action's Python setup still runs on a dry run, so
it downloads Python 3.12 when the runner's tool cache lacks it (see
[Development](#development)).

`mode: verify` is the non-writing counterpart of a real run: it checks
every source and destination as promotion would, fails on any
`missing` or `conflict`, and writes nothing. With `on_conflict:
overwrite` a real run would replace a release tag holding a different
digest, so verify warns and reports it `ready` instead of `conflict`.

## Compatibility

`tests/test_equivalence.py` runs the lane's "Promote staged images"
step body, vendored verbatim in `tests/legacy/`, and the action
against the same scripted registry. For each scenario it compares the
exit status and the registry left behind: every tag and every manifest
each repository holds. Dry runs also compare log lines and step
summaries. The scenarios cover releases of more than one image,
multi-architecture
indexes, Artifactory-style path bases, a failing copy (no `latest`
moves in either) and a missing image. The tests also compare the login
endpoints
against the lane's "Resolve registry username and login endpoints"
step for a set of bases.

Deliberate differences, each asserted by its own test:

- a release tag already holding a **different** digest: the lane
  overwrites it; the action fails, unless `on_conflict: overwrite`
- a **missing** staged image after others: the lane releases the
  earlier images and then fails; the action writes nothing
- a release tag already holding the **same** digest: the registry
  ends up the same, but the action copies nothing and reports
  `skipped`
- registry bases without a registry host, which the lane would pass
  to crane as Docker Hub references: the action refuses them
- a source that is the destination itself: the registry ends up the
  same, but the action skips it with a notice, appended to the lane's
  dry-run summary
- `push_latest` for a release older than one already there: the lane
  moves `latest` back to it; the action leaves `latest` alone, and
  matches the lane when `latest_policy` is `always`. A dry run's
  summary appends the `latest` decisions below the lane's verbatim
  summary

The Jenkins `global-jjb` container release job skips an image whose
release tag already exists, whatever it holds. The action skips when
the digests match and never otherwise; a mismatch is the case a
release must not paper over.

## Notes

Signing is out of scope. The `promoted` output carries what a signing
step needs: `image` and `digest` for each released image.

### Development

The action needs Python 3.11 or later, with no dependencies beyond the
standard library. It sets up its own Python 3.12 with a pinned
`actions/setup-python` step and runs it in isolated mode (`-I`), so
neither the caller's `PATH` nor a `.python-version` file in its
checkout chooses the interpreter. That step runs with
`update-environment: false`, leaving `PATH` unchanged for the caller's
later steps. That step runs in every mode, `dry_run`, `validate` and
`namespace` included. GitHub-hosted runners carry Python 3.12 in their
tool cache; elsewhere the step downloads it, so a self-hosted runner
needs either 3.12 in its tool cache or network access to the
`actions/python-versions` releases, whatever `python3` its system
provides. The tests also need Bash and `jq`, which the vendored lane
scripts in `tests/legacy/` call.

```shell
python3 -m unittest discover -s tests -t .
```

`tests/fuzz/` holds Atheris fuzz harnesses for the code that reads
input the action does not control: `fuzz_refs.py` covers registry
bases, login endpoints and canonical repositories,
`fuzz_release_inputs.py` covers `containers_json` and `images_json`,
and `fuzz_latest.py` covers the `latest` rule. Each harness names
the contract it checks, and `tests/test_fuzz.py` replays every seed
through those checks without Atheris. An organisation job fuzzes
them daily. To fuzz one by hand on Linux x86_64 with CPython 3.12 to
3.14:

```shell
python3 -m venv /tmp/fuzz && /tmp/fuzz/bin/pip install atheris
/tmp/fuzz/bin/python tests/fuzz/fuzz_refs.py -max_total_time=60
```

With no input directory a harness fuzzes from its own seeds; given
input files, it runs each once and exits.

`tests/fakecrane.py` stands in for crane, modelling the messages and
behaviour of crane 0.22.1 as measured against a `registry:2`
container. The CI workflow also runs the action against a real local
registry, with and without authentication.

[docker-workflows]: https://github.com/lfreleng-actions/docker-workflows
[docker-workflows#30]: https://github.com/lfreleng-actions/docker-workflows/issues/30
[docker-workflows#115]: https://github.com/lfreleng-actions/docker-workflows/issues/115
[SemVer 2.0.0]: https://semver.org/spec/v2.0.0.html
