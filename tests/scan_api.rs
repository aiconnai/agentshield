//! Equivalence between `ScanRequest` and the `scan*` functions.

use std::path::PathBuf;

use agentshield::coverage::{ScanCoverage, ScanCoverageDetails};
use agentshield::output::OutputFormat;
use agentshield::rules::Severity;
use agentshield::{
    ScanOptions, ScanReport, ScanRequest, render_report, render_report_with_coverage_details,
    resolve_scan_policy, scan, scan_with_coverage, scan_with_coverage_details,
    scan_with_path_filter_overrides, scan_with_resolved_policy, scan_with_resolved_policy_details,
};

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mcp_servers/safe_calculator")
}

fn options() -> ScanOptions {
    ScanOptions {
        ignore_tests: true,
        fail_on_override: Some(Severity::Info),
        ..ScanOptions::default()
    }
}

fn patterns() -> (Vec<String>, Vec<String>) {
    (Vec::new(), vec!["not-present/**".to_owned()])
}

fn stable_json(output: String) -> serde_json::Value {
    let mut report: serde_json::Value = serde_json::from_str(&output).unwrap();
    assert!(
        report
            .as_object_mut()
            .unwrap()
            .remove("generated_at")
            .is_some()
    );
    report
}

fn assert_same_report(actual: &ScanReport, expected: &ScanReport) {
    assert_eq!(actual.target_name, expected.target_name);
    assert_eq!(actual.scan_root, expected.scan_root);
    assert_eq!(actual.fingerprints, expected.fingerprints);
    assert_eq!(actual.targets.len(), expected.targets.len());
    assert_eq!(actual.path_filter_summary, expected.path_filter_summary);
    assert_eq!(
        stable_json(render_report(actual, OutputFormat::Json).unwrap()),
        stable_json(render_report(expected, OutputFormat::Json).unwrap())
    );
}

fn assert_same_details(
    actual: &(ScanReport, ScanCoverageDetails),
    expected: &(ScanReport, ScanCoverageDetails),
) {
    assert_same_report(&actual.0, &expected.0);
    assert_eq!(actual.1, expected.1);
    assert_eq!(
        stable_json(
            render_report_with_coverage_details(&actual.0, OutputFormat::Json, &actual.1).unwrap()
        ),
        stable_json(
            render_report_with_coverage_details(&expected.0, OutputFormat::Json, &expected.1)
                .unwrap()
        )
    );
}

#[test]
fn default_request_matches_scan() {
    let path = fixture();
    let outcome = ScanRequest::new(&path).run().unwrap();
    let report = scan(&path, &ScanOptions::default()).unwrap();

    assert_same_report(&outcome.report, &report);
}

#[test]
fn request_matches_path_filter_and_coverage_variants() {
    let path = fixture();
    let options = options();
    let (include, exclude) = patterns();
    let expected = ScanRequest::new(&path)
        .options(options.clone())
        .path_filters(&include, &exclude)
        .run()
        .unwrap()
        .into_parts();

    let report = scan_with_path_filter_overrides(&path, &options, &include, &exclude).unwrap();
    assert_same_report(&report, &expected.0);

    let details = scan_with_coverage_details(&path, &options, &include, &exclude).unwrap();
    assert_same_details(&details, &expected);

    let (report, coverage) = scan_with_coverage(&path, &options, &include, &exclude).unwrap();
    assert_same_report(&report, &expected.0);
    assert_eq!(coverage, ScanCoverage::from(expected.1));
}

#[test]
fn resolved_policy_request_matches_resolved_policy_variants() {
    let path = fixture();
    let options = options();
    let (include, exclude) = patterns();
    let policy = resolve_scan_policy(&path, &options).unwrap();
    let expected = ScanRequest::new(&path)
        .options(options.clone())
        .resolved_policy(policy.clone())
        .path_filters(&include, &exclude)
        .run()
        .unwrap()
        .into_parts();

    let details =
        scan_with_resolved_policy_details(&path, &options, policy.clone(), &include, &exclude)
            .unwrap();
    assert_same_details(&details, &expected);

    let (report, coverage) =
        scan_with_resolved_policy(&path, &options, policy, &include, &exclude).unwrap();
    assert_same_report(&report, &expected.0);
    assert_eq!(coverage, ScanCoverage::from(expected.1));
}
