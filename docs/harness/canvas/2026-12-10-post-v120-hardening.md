# Post-v1.2.0 hardening

The review of `3ae257b` traced policy resolution, file intake, detector evidence, proxy
transports, report consumers, autofix, and Python artifacts. The implementation
keeps the adapter, IR, rule, and output stages. The regressions in each stage
define the merge criteria.

## Approaches

- Extend strict input validation at the existing policy and transport entry
  points. Changing defaults for all scans would break deliberate policy omission
  and legacy consumers.
- Check file identity at open and carry analysis gaps through the report.
  Preserve the original Rust coverage types and offer detailed coverage through
  the new scan entry points.
- Base high-confidence dataflow findings on observed bindings. A wholesale parser
  rewrite would make it harder to isolate behavior changes and measure the existing corpus.
- Reuse Python framework probes and binding facts within one scan. Binding
  results can be shared when the path, language, and source bytes match.
- Send a typed status from the CLI to integrations and preserve existing report
  formats. Parsing the console presentation couples the Action to human output.
- Exercise installed wheels before uploading the same files for publication.
  Source-tree unit tests cannot check the contents of the wheel.

## Complexity and edge cases

| Stage | Cost or limit | Cases to verify |
|---|---|---|
| Scan intake | File reads remain capped per file. Path resolution costs scale with path depth. Moving owned targets avoids a full source-content copy. | Deliberate pruning, incomplete reads, document-only targets, mixed-language scan |
| Detectors | Graph traversal retains explicit depth and visit limits. Bindings use the facts available in the analyzed scope. | Independent local values, demonstrated argument propagation, ordinary formatted returns |
| Runtime | Bound connection admission, headers, bodies, handshake time, and buffered SSE data. Separate GET and POST stream reservations preserve capacity for ordinary requests. | Nondefault destination port, unsupported scheme, idle SSE disconnect, stdio child exit |
| Artifacts | Validate status and emitted artifacts once per scan or build. | Paths with spaces, a repeated scan in one job, an installed wheel outside the source checkout |

## Compatibility and rollback

| Surface | Risk | Mitigation and rollback |
|---|---|---|
| CLI and policy | Mistyped or missing explicit policy now fails. | Keep omission defaults. Verify operator errors and document the opt-in coverage gate. Revert the gate independently of parser improvements if needed. |
| DSSE and baselines | Incomplete coverage prevents certification, and a baseline refresh retains current matching findings. | Keep existing schemas and verify complete-input interoperability. Compare output fingerprints before and after filtering. |
| JSON, SARIF and Action | New metadata and error classification could change downstream assumptions. | Preserve report fields, validate typed status separately, and cover old pinned CLI behavior. Revert the new consumer before reverting the producer. |
| VS Code and autofix | Fingerprints depend on scan context, and a stale diagnostic may have moved. | Keep file identity and resolve the fingerprint again before writing. Preserve directory-mode CLI fixes and error on stale selections. |
| Python and release | An architecture-specific wheel may fail to import or run on its target. | Smoke-test the exact wheel outside the checkout before uploading. The workflow still controls when publishing is enabled. |
| Local harness | Integrated tests and lint can miss untested input contracts. | Keep the existing gate commands and run independent diff review against the final tree. |

## Verification

The implementation uses base commit `3ae257b89aad2d4c602d5d86bec81721fa06409e`.
The tested source snapshot has manifest SHA-256
`a6bf35df52cfe6bf58f74a12f0d1bef8dbe3f17c49cf4bb5838d53a06e100112`.

| Check | Result |
|---|---|
| `cargo test --offline --locked --all-features --no-fail-fast` | 1,152 passed on macOS ARM64 and 1,152 on Linux ARM64, including doctests. Linux ran in an isolated container with networking disabled. |
| Feature matrix | 948 tests passed without default features and 26 tests passed in the isolated runtime guard. Standalone Python, TypeScript, runtime, and combined runtime/guard builds succeeded. |
| Formatting, lint, and supply chain | `cargo fmt --all --check`, all-targets/all-features Clippy with warnings denied, `cargo deny check`, `actionlint`, and `git diff --check` passed. |
| Repository harness | The full local sensor suite passed. The Hermes fixture now checks that independent server definitions do not establish credential flow. A separate existing MCP fixture checks the positive flow. |
| Action and extension | The Action smoke passed with current and legacy CLI paths. Thirteen extension tests passed, npm audit reported zero vulnerabilities, and the VSIX manifest and compiled modules were checked. |
| Python and Cargo packages | The Apple Silicon wheel passed the workflow's isolated install check and 11 SDK tests. The Intel wheel was cross-built and its Mach-O architecture verified. Both source archives contain the tested Rust sources, and Cargo verified its packaged crate. |

Windows verification covered the checked-open module and its tests through
cross-compilation and Clippy. Native Windows and Intel runtime checks and the
hosted publication jobs are outside the local verification record. Earlier
Darwin kernels treat the search-only open flag as a read open. This can affect
ancestors that grant search permission alone. [Platform reference](https://github.com/fish-shell/fish-shell/blob/master/src/fds.rs#L168-L172)

## Performance measurement

Nine alternating warm release scans used the same local corpus of 197 files
and the same feature set on Apple Silicon. Both versions reported zero findings.

| Metric | Base | Candidate |
|---|---:|---:|
| Median end-to-end scan | 197.52 ms | 227.54 ms |
| Median peak RSS | 34.55 MiB | 32.67 MiB |

The candidate took 15.2% longer and used 5.4% less peak RSS on this sample.
Isolated experiments reduced Python discovery reads from 485 to 97 and
reduced the measured bindings phase by about 48%. These experiments compared
each optimization with its prior implementation. The Criterion end-to-end
polyglot benchmark completed with a central estimate of 47.49 ms.
