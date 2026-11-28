# Changelog

All notable releases of S3 Checker. The source of truth is the
[GitHub Releases page](https://github.com/zapstiko/S3-Checker/releases).

## v2.2.0 — 2026-11-28

Current release.

### Added

- Live payload view: the progress line shows the bucket names currently being
  tried (`--show-payloads`, on by default; disable with `--show-payloads=false`).
  Tried payloads vanish as the line refreshes — only valid findings
  (PUBLIC / PRIVATE / EXISTS) stay in the terminal.
- Takeover scans now show progress for the domains being checked.

## v2.1.0 — 2026-11-28

Current release.

### Added

- Self-update: `--update` (or `-u`) checks the latest GitHub release and
  replaces the running binary in place
- Asset selection by OS/architecture, SHA-256 verification against the
  release `checksums.txt`, and a `.old` rollback backup
- `GITHUB_TOKEN` / `GH_TOKEN` support to avoid GitHub API rate limits

### Changed

- Module path moved to `github.com/zapstiko/s3-checker/v2` to follow Go
  major-version tagging. Install with
  `go install github.com/zapstiko/s3-checker/v2@latest`; the binary is still
  named `s3-checker`. Legacy v1.x tags remain installable from the original
  module path. Because the module-path fix landed in this release, v2.0.0
  cannot be installed with `go install`; use v2.1.0, release binaries, or
  `go install github.com/zapstiko/s3-checker/v2@v2.1.0`.

## v2.0.0 — 2026-11-08

Stable release.

### Added

- Correct S3 classification: `200` public listing, `403` private, `404` unclaimed, `301/307` region redirects
- Automatic region detection through `x-amz-bucket-region`
- Read-only permission and exposure enumeration (`-p`):
  - ListBucket and object listing
  - ACL, bucket policy, website, CORS, logging, versioning, tagging
  - encryption, lifecycle, replication, public access block, object lock
  - notifications, multipart uploads, and safe object `HEAD` probes
- Public write detection from ACL grants and bucket policies
- S3 takeover detection (`-d`) with CNAME parsing and `NoSuchBucket` fallback
- AWS and S3-compatible providers: DigitalOcean, Wasabi, B2, Linode, Scaleway, GCS, custom
- Exact, deep, and remote wordlist modes
- Generated 87,484-entry master wordlist and 645 mutation keywords
- JSON, JSONL, and CSV output
- Global rate limiter, retries with backoff, proxy support, graceful interruption
- Target lists (`-tL`) and bucket lists (`-bL`)

### Fixed

- The old per-worker rate limiter multiplied the effective request rate
- Dotted bucket names now use path-style URLs to avoid TLS wildcard failures
- Output and progress are separated so structured output stays machine-readable

## v1.3.1 — 2026-03-01

Final legacy release before v2.

### Added

- GrayHatWarfare enrichment via `GHW_API_KEY`
- `osint.sh` bucket search
- `-v` version flag

### Changed

- Updated banner and help output
- Improved exclude-status parsing

## v1.3.0 — 2026-02-27

### Added

- Help menu with usage examples
- Multi-code exclusion (`-e 403,404`)
- Colorized output and status filtering
- Explicit version constant

## v1.2.0 — 2026-02-27

Earliest explicitly versioned release.

### Included

- Target-aware bucket permutations
- Bucket existence checks
- Custom wordlists
- Concurrency and rate limiting
- Status filters and file output

## v1.0.0 — 2026-02-27

Initial public release, reconstructed from the first commit `dc4418a`. The original README was titled **lazys3** and listed the changelog entry **“1.0 - Release.”**

### Included

- Target-aware bucket permutations
- Bucket existence checks
- Custom wordlist support
- Output file support
- Original 196-entry embedded prefix list
