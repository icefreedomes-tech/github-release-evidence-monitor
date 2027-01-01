# GitHub Release Evidence Monitor

A local-first evidence dashboard for public GitHub projects. A green branch is not
proof that the released artifact came from the tested code. This tool connects the
published release, exact tag commit, configured workflow attempts and jobs,
artifact metadata, cryptographic provenance, and observation history.

## Quick start

Requires Python 3.11+; optional GitHub CLI for native attestation verification.
No third-party Python runtime dependencies. No required hosting or API key.

```sh
python -m release_monitor refresh
python -m release_monitor serve --interval 1800
```

Open http://127.0.0.1:8765. Stop an interactive process with Ctrl+C.
Use watchlist.json to configure explicit workflow gates, required jobs/steps,
expected release asset and signer. The example uses two public MCP projects.
Missing evidence is UNKNOWN, not a pass. A branch HEAD is separately displayed.

## Evidence and limits

- PASS means all configured criteria are currently satisfied, not that software is
  defect-free. FAIL means a configured check did not succeed. UNKNOWN means
  evidence is missing or incomplete. STALE means refresh or verification is due.
- Exact release tag, commit, asset ID, SHA-256, signer and policy bind a proof.
  The verified certificate repository ID and statement subject digest must also match. Older stored proof records need a fresh verification. Metadata is not cryptographic verification. The local file is explicitly
  selected by the operator; no automatic asset downloads or execution.
- A fresh observation lasts one hour; a native artifact proof lasts seven days.
  A changed asset or policy does not inherit a pass.
- A 403 without quota evidence is not automatically a rate-limit error. Numeric
  quota headers are tracked and an in-process quota pause respects reset and
  retry timing. Last-known release records are visibly historical, never a
  current pass. A restart resets the in-process quota pause.
- Public GitHub only: up to ten configured repositories, 40 requests/refresh,
  eight pages/collection. A larger watchlist can require a smaller set or
  longer interval. GitHub anonymous API quotas apply; if needed set only a
  user-supplied read-only token via RELEASE_MONITOR_GITHUB_TOKEN. Never enter
  it in the dashboard or commit it. The optional GitHub CLI uses its own
  authorized GitHub session for attestation verification.
- Release identity, tag, configured asset and successful workflow attempts are rechecked during collection. This is bounded two-point consistency evidence, not an atomic GitHub snapshot. Changes or unavailable confirmation yield UNKNOWN; observations made before consistency rechecks require a fresh collection.
- Automatic refresh is local, 30 minutes or slower while the process runs.
  No notifications or background installation. Data stays in data/.
  Loopback-only UI, no remote access or GitHub writes. Download counts are
  release asset counts, not unique installations.

```sh
python -m release_monitor report
python -m release_monitor verify icefreedomes-tech/whoop-mcp PATH_TO_EXISTING_ARCHIVE
python -B -m unittest discover -s tests -v
python -B tests/mutation_check.py
```

JSON export includes evidence, reasons, observed changes and historical records. Changes compare consecutive complete observations, including across collection gaps; timestamps identify when changes were observed, not necessarily when they happened. Repository, release and asset identity changes are separate from download deltas; missing identity never implies a delta.

## Release verification

The source archive is built from an explicit allowlist, without private data,
research snapshots, caches, virtual environments or tokens.

```sh
python scripts/package_release.py dist/release-monitor.zip
```

For a published release with an actual GitHub attestation, verify the downloaded
archive with GitHub CLI against the repository and tag commit, and compare the
SHA-256 with the published checksum. An unsigned local build is not an attested
release. See [GitHub's attestation documentation](https://docs.github.com/en/actions/concepts/security/artifact-attestations).

Contact: alex@eliseev.dev. License: MIT.
