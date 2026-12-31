# Release checklist (develop → main)

What the owner executes for every `vX.Y.Z`. The repository never deploys by
itself: there are no deploy credentials here, and the host-side steps wait
for [the pilot runbook](pilot.md).

## Versioning

- Semver, `vMAJOR.MINOR.PATCH`, tagged on `main` only.
- MINOR bumps when the service gains a user-visible capability (a new panel
  route, a new policy field, a new resolver behaviour); PATCH for fixes;
  MAJOR when the database schema, the service config or the policy format
  changes in a way an upgrade cannot absorb silently.
- `project(gatekeeper VERSION ...)` in CMakeLists.txt and `version` in
  vcpkg.json move with the tag.

## Before the release PR

1. `develop` green: CI (Windows, macOS), the DNS lab (Ubuntu, Windows), and
   the coverage gate locally on top of the merge candidate.
2. Every ADR touching the release is Accepted or has its open questions
   answered in its Status section.
3. The audit trail and counters schema changes, if any, are covered by a
   migration that an older database can apply.
4. `pre-commit run --all-files` passes on the release branch.
5. The changelog lives in the release PR description: what changed, what
   decisions were made, what is left open.

## The release PR

1. Open a PR from `develop` into `main`. CI checks the source branch.
2. Squash-merge is not used for releases: the PR merges with a merge commit so
   `main` keeps the release boundary.
3. Tag `vX.Y.Z` on the merge commit in `main`, annotated, message
   `gatekeeper vX.Y.Z`.

## After the tag

1. Build the Windows artifact from the tag (`cmake --preset windows-release`),
   name it `gatekeeper-vX.Y.Z-windows-amd64.zip`, and record its SHA-256 next
   to the artifact the way NLnetLabs publishes theirs — our own binaries carry
   no Authenticode signature either, and the pilot host verifies downloads by
   hash.
2. Keep the previous artifact and the previous database backup; the rollback
   is: stop the service, restore the previous artifact and database files,
   restore the matching policy and peer sources, start, run the
   [pilot verification](pilot.md#3-verification-per-client). Keep the
   backup and prior package outside the 30-day Actions retention window.
3. `.github/workflows/deploy.yml` is a draft.
   on a manual `workflow_dispatch` for a tag on `main` it builds the Windows
   artifact, tests it, hashes it and publishes it as a run artifact. Extract
   the Actions download and compare the SHA-256 of the inner versioned ZIP
   with its entry in `SHA256SUMS` before extracting the package. The ZIP
   includes the executable, sample configuration and both runbooks.
   Before upload the packager checks the ZIP against the Release build,
   CMake version and vcpkg manifest. On a trusted checkout, verify the
   downloaded inner ZIP and its neighboring manifest before extraction:

   ```powershell
   python scripts/verify_windows_package.py path/to/gatekeeper-v0.2.0-windows-amd64.zip
   ```

   Require exit 0. Match the hash to the trusted release run. The ZIP and
   manifest alone establish integrity only relative to each other.
   The workflow does nothing
   more. It holds no credentials, it does not deploy, and it must not run on
   push or pull requests. The host-side steps stay manual until the ADR 0001
   host rows are verified and the owner decides how credentials reach the
   host; the staging job in the draft prints that checklist.

## Windows loopback rehearsal from v0.1.0

Run the local check with Python, OpenSSL and Unbound on Windows. Use trusted
packages in separate directories, each with its own SHA256SUMS. Set
UNBOUND_SBIN to the directory containing the resolver tools if needed.

```powershell
python tests/integration/dns/rehearse.py old/gatekeeper-v0.1.0-windows-amd64.zip new/gatekeeper-v0.2.0-windows-amd64.zip
```

The check verifies both hashes, starts each executable in foreground mode
on loopback and checks the schema 1 to 3 migration, active policy version,
SQLite integrity and DNS answers. It changes the policy, restores the
stopped executable, database and policy byte for byte, then restarts the
old version against a fresh resolver configuration. The CLI status check
must report the resolver running before and after the upgrade, stopped
before restoration and running again after rollback. The temporary lab is
removed on exit. The check snapshots counters by policy and UTC day before
the upgrade. If the previous sampler recorded no rows, it reports that and
seeds the row described below. It checks exact preservation at migration,
waits for at least two new allows and two denies on the active policy, and
compares every restored row after the old service starts, before new probes.
After those probes it checks that no historical row or count was lost.

The tagged v0.1.0 executable created a schema 1 database. Its Windows sampler
recorded no rows, so the rehearsal seeded one current-day row with 11 allows,
7 denies and 2 errors. The 0.2.0 build migrated to schema 3, preserved the
active policy and increased the counters. SQLite integrity and foreign key
checks passed. A policy edit blocked later.test. Restoring the stopped
service's executable, database and policy source restored the original DNS
answers. The backup matched before restart. The old binary created a second
version of the same policy on its first poll. Its retention test also failed
because it uses fixed December dates against the current clock.
