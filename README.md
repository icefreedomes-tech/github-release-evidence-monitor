# GitHub Release Evidence Monitor

A local-first evidence dashboard for public GitHub projects. A green branch is not
proof that the released artifact came from the tested code. This tool connects the
published release, exact tag commit, configured workflow attempts and jobs,
artifact metadata, cryptographic provenance, and observation history.

## Quick start

Requires Python 3.11+. Native attestation verification needs GitHub CLI
with structured verification output (tested with gh 2.97.0).
No third-party Python runtime dependencies. No required hosting or API key.

```sh
python -m release_monitor refresh
python -m release_monitor serve --interval 1800
```

Open http://127.0.0.1:8765. Stop an interactive process with Ctrl+C.
Use watchlist.json to configure explicit workflow gates, required jobs/steps,
expected release asset and signer. The example uses two public MCP projects.
Missing evidence is UNKNOWN. A branch HEAD is separately displayed.
The server reads the watchlist for each report, export and refresh. Each collection
uses one policy revision. An edited policy requires a new observation. An unreadable
watchlist makes current evidence unavailable until the file is corrected.
The dashboard returns HTTP 409 for a refresh while a manual or scheduled
collection is running, including preparation of its report. Once that work
finishes, a manual request within 60 seconds of the last accepted start returns
HTTP 429. At 60 seconds a new start is allowed. Sending a response does not
keep a collection active. Rejected requests do not restart the timer.
The PowerShell launcher serves stored data immediately and waits 30 minutes
for the first scheduled refresh.

## Evidence and limits

- PASS means all configured criteria are currently satisfied, not that software is
  defect-free. FAIL means a configured check did not succeed. UNKNOWN means
  evidence is missing or incomplete. STALE means refresh or verification is due.
- Exact release tag, commit, asset ID, SHA-256, signer and policy bind a proof.
  Verification requests SLSA provenance v1 (`--predicate-type https://slsa.dev/provenance/v1`)
  and denies self-hosted runners (`--deny-self-hosted-runners`), so multi-attestation
  bundles (for example provenance plus SBOM) are accepted when the SLSA v1 certificate
  repository ID and statement subject digest match. Older stored proof records need a fresh verification. Metadata is not cryptographic verification. The local file is explicitly
  selected by the operator and limited to 100 MiB. No automatic asset downloads or execution.
- A fresh observation lasts one hour; a native artifact proof lasts seven days.
  A changed asset or policy does not inherit a pass.
- A 403 alone does not establish a quota error. Numeric reset/retry values and
  HTTP-date `Retry-After` headers are honored in full and shared across restarts
  and processes using the same database, without sending requests before the
  server-permitted time. Implausible values above 24 hours halt automatic requests
  until the operator checks GitHub's rate limit and runs
  `python -m release_monitor recover-pause`, which refuses to clear a valid active
  pause and keeps at least a 60-second cooldown.
  Repository lookups are case-insensitive.
  Last-known releases are historical. An interrupted read leaves evidence incomplete.
- Public GitHub only. Up to ten distinct repositories, 40 requests per refresh,
  eight pages per collection. A longer interval does not increase a single pass.
  The first repository rotates when the first request is reserved. A pass that
  runs out of budget can leave projects UNKNOWN. GitHub quotas also apply.
  If needed set only a
  user-supplied read-only token via RELEASE_MONITOR_GITHUB_TOKEN. Never enter
  it in the dashboard or commit it. The optional GitHub CLI uses its own
  authorized GitHub session for attestation verification.
- Release identity, tag, selected asset and successful workflow attempts are
  rechecked during collection. Two reads cannot guarantee an atomic snapshot.
  Missing confirmation, ambiguous run ordering or conflicting source identities
  prevent a pass. Incomplete jobs and steps are UNKNOWN. Completed unsuccessful
  gates are FAIL. A stale observation overrides the displayed overall status.
- Automatic refresh is local, 30 minutes or slower while the process runs.
  No background installation. Data stays in data/ by default.
  Loopback-only UI, no remote access or GitHub writes. Download counts are
  release asset counts, not unique installations.

## Local budgets and upgrades

Edit `release_monitor/limits.json` and restart the process to change the limits.
The default UTC hour allows 580 REST attempts and 20 native verification invocations,
roughly ten times the two-project pilot load. The latter counts each verifier launch.
The monitor cannot count HTTP calls made inside gh. A reservation commits before the
attempt, including a failed one. The console warns once at 80 percent per budget
per hour. The process does not retry an exhausted budget. The project database
is the shared ledger. Separate databases do not coordinate.

Stop other versions and back up the local database before upgrading. The first
open of a version 1 database adds a state table and an observation index without
rewriting evidence. Older positive observations require refresh under the
current collector. A valid matching version 2 artifact proof can still be reused.
Report and verification select the newest observation by true UTC instant across
both existing and new rows, with insertion order breaking exact ties. The offline
rollback SQL in `release_monitor/downgrade.sql` retains the ledger. An older client
does not enforce it.

## Inspect and test

Read the report for the evidence state. A completed refresh can record UNKNOWN.
Node is needed only for frontend tests (tested on Node 24).

```sh
python -m release_monitor report
python -m release_monitor verify icefreedomes-tech/whoop-mcp PATH_TO_EXISTING_ARCHIVE
python -B -m unittest discover -s tests -v
python -B tests/mutation_check.py
node --test tests/test_frontend.cjs
```

JSON export includes evidence, reasons, observed changes and the most recent
30 observations. One older complete observation anchors comparisons across gaps.
Timestamps identify observation time. Release changes include both IDs and commits.
Repository, release and asset identity changes are separate from download deltas.
Missing identity never implies a delta.

## CI checks

An ordinary branch push or pull request that modifies only the existing
README.md runs the scope tests and lightweight README validation. Validation checks
encoding, line endings, fenced code blocks, link syntax, local link targets and
common secret markers. External links are not fetched. This is not a comprehensive
secret scan. Any other change, unknown diff, tag push or manual CI dispatch runs the
full Windows and Linux test matrix. The release packaging and attestation workflow
always runs its full release checks.

The full mutation suite runs all 28 cases. The Windows runner uses at most two
workers and a 120-second per-case timeout; Linux uses at most four workers and
60 seconds. A timeout is a failed check, never a detected mutation.

## Release verification

The source archive is built from an explicit allowlist, without private data,
research snapshots, caches, virtual environments or tokens. The builder checks
a temporary ZIP before replacing the requested output. A failed build leaves
an earlier successful archive intact.

```sh
python scripts/package_release.py dist/release-monitor.zip
```

For a published release with an actual GitHub attestation, verify the downloaded
archive with GitHub CLI against the repository and tag commit, and compare the
SHA-256 with the published checksum. An unsigned local build is not an attested
release. See [GitHub's attestation documentation](https://docs.github.com/en/actions/concepts/security/artifact-attestations).

Download the [verified v0.2.0 release](https://github.com/icefreedomes-tech/github-release-evidence-monitor/releases/tag/v0.2.0), including the archive and SHA-256 checksums.

Author and maintainer: [Alexey Eliseev](https://github.com/icefreedomes-tech).
Contact: alex@eliseev.dev. License: MIT.
