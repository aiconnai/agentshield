# Rust API

The `agent-shield` crate is imported as `agentshield`. This page defines its
stable facade and how to move to `ScanRequest`.

## Stable facade

These crate-root items are the supported entry points and follow semantic
versioning:

| Purpose | Items |
|---------|-------|
| Describe and run a scan | `ScanRequest`, `ScanOutcome`, `ScanOptions` |
| Read results and status | `ScanReport`, `ScanStatus`, `ScanStatusOutcome`, `coverage::CoverageReport` |
| Inspect policy before scanning | `resolve_scan_policy` |
| Compatible scan functions | `scan`, `scan_with_path_filter_overrides`, `scan_with_coverage`, `scan_with_coverage_details`, `scan_with_resolved_policy`, `scan_with_resolved_policy_details` |
| Rendering | `render_report`, `render_report_with_coverage`, `render_report_with_coverage_details`, `render_report_with_coverage_details_and_rules`, `render_report_with_experimental_risk`, `render_report_with_experimental_risk_and_coverage`, `render_report_with_experimental_risk_and_coverage_details` |

Types that appear in these signatures and public fields, such as `OutputFormat`,
`Finding`, `ResolvedPolicy` and `ScanCoverageDetails`, are part of the contract
where the facade uses them. The experimental risk renderers keep their
signatures, but the content of the risk index is informational and may change.

Other public modules remain exported and usable. They expose implementation
building blocks and are not covered by the facade commitment.

## Using `ScanRequest`

```rust,no_run
use std::path::Path;

use agentshield::output::OutputFormat;
use agentshield::{ScanOptions, ScanRequest, render_report_with_coverage_details};

fn main() -> Result<(), agentshield::error::ShieldError> {
    let exclude = vec!["examples/**".to_owned()];
    let outcome = ScanRequest::new(Path::new("./my-mcp-server"))
        .options(ScanOptions {
            ignore_tests: true,
            ..ScanOptions::default()
        })
        .path_filters(&[], &exclude)
        .run()?;

    let json = render_report_with_coverage_details(
        &outcome.report,
        OutputFormat::Json,
        &outcome.coverage,
    )?;
    println!("{json}");
    Ok(())
}
```

`ScanRequest` has private fields and `ScanOutcome` is `#[non_exhaustive]`, so
both can grow without breaking callers. New scan inputs are added as
`ScanRequest` methods. `ScanOptions` keeps its public fields for compatibility;
construct it with `..ScanOptions::default()`.

## Moving from the `scan*` functions

All `scan*` functions run the same pipeline as `ScanRequest::run`. Their
signatures and return types are unchanged.

| Existing call | `ScanRequest` equivalent |
|---------------|--------------------------|
| `scan(path, &options)` | `.options(options)`, then `run()?.report` |
| `scan_with_path_filter_overrides(path, &options, &include, &exclude)` | add `.path_filters(&include, &exclude)` |
| `scan_with_coverage_details(..)` | `run()?.into_parts()` |
| `scan_with_coverage(..)` | convert `outcome.coverage` with `ScanCoverage::from` |
| `scan_with_resolved_policy_details(.., policy, ..)` | add `.resolved_policy(policy)` |
| `scan_with_resolved_policy(.., policy, ..)` | add `.resolved_policy(policy)` and convert the coverage |

Rendering functions do not change. Keep using `render_report*` or
`ScanReport::render`.

## Deprecation policy

Migration is optional. The transition is gradual:

1. **Current.** `ScanRequest` is recommended for new code. No function carries
   `#[deprecated]`, so upgrading produces no new compiler warnings, including in
   builds that deny warnings.
2. **Later, if warranted.** Documentation may mark individual `scan*` variants
   as legacy. They keep compiling without warnings and stay exported.
3. **A future major release.** Adding `#[deprecated]` or removing an item is
   considered only at a major version boundary, announced beforehand in the
   release notes with its replacement.
