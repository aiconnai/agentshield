use crate::ir::data_surface::{TaintSinkType, TaintSourceType};
use crate::ir::{ArgumentSource, ScanTarget};
use crate::rules::{
    AttackCategory, Confidence, Detector, Evidence, Finding, OwaspMcp, RuleMetadata, Severity,
};

/// SHIELD-013: Metadata SSRF
///
/// Detects when tool arguments flow to HTTP requests that could target
/// cloud metadata endpoints (169.254.169.254, etc.) or private IP ranges.
/// This is a more dangerous variant of general SSRF (SHIELD-003).
pub struct MetadataSsrfDetector;

/// Whether `text` references a known cloud metadata endpoint (case-insensitive),
/// including IPv4-mapped/NAT64/6to4/IPv6-compatible spellings, AWS IPv6,
/// Azure WireServer, GCP metadata hostnames, and fullwidth IDNA digits.
/// Shared with the runtime guard via [`crate::net_policy`].
#[cfg(feature = "runtime-guard")]
pub(crate) fn references_metadata_endpoint(text: &str) -> bool {
    crate::net_policy::text_references_metadata_endpoint(text)
}

/// Returns the destination class if the URL string targets a cloud metadata
/// endpoint or private/local/link-local network.
fn is_metadata_or_private(url: &str) -> Option<&'static str> {
    if crate::net_policy::text_references_metadata_endpoint(url) {
        return Some("cloud metadata endpoint");
    }

    let host = crate::net_policy::extract_host_from_token(url)?;
    if crate::net_policy::is_metadata_ip(host) {
        return Some("cloud metadata endpoint");
    }
    if crate::net_policy::is_localhost(host)
        || crate::net_policy::is_private_ip(host)
        || crate::net_policy::is_link_local(host)
    {
        return Some("private network");
    }
    None
}

impl Detector for MetadataSsrfDetector {
    fn metadata(&self) -> RuleMetadata {
        RuleMetadata {
            id: "SHIELD-013".into(),
            name: "Metadata SSRF".into(),
            description: "Tool arguments flow to HTTP requests that could target \
                          cloud metadata endpoints or private networks"
                .into(),
            default_severity: Severity::Critical,
            attack_category: AttackCategory::Ssrf,
            cwe_id: Some("CWE-918".into()),
            owasp_mcp: Some(OwaspMcp::InsecureCommunication),
        }
    }

    fn run(&self, target: &ScanTarget) -> Vec<Finding> {
        let mut findings = Vec::new();

        let mut sink_urls = std::collections::HashMap::new();
        for op in &target.execution.network_operations {
            if let ArgumentSource::Literal(url) = &op.url_arg {
                sink_urls.insert(&op.location, url.as_str());
            }
        }

        // Phase 1: Check taint paths from ToolArgument -> HttpRequest
        for path in &target.data.taint_paths {
            if matches!(path.source.source_type, TaintSourceType::ToolArgument)
                && matches!(path.sink.sink_type, TaintSinkType::HttpRequest)
            {
                let target_type = sink_urls
                    .get(&path.sink.location)
                    .and_then(|url| is_metadata_or_private(url));
                if has_finding_at_location(&findings, &path.sink.location) {
                    continue;
                }
                findings.push(Finding {
                    rule_id: "SHIELD-013".into(),
                    rule_name: "Metadata SSRF".into(),
                    severity: Severity::Critical,
                    confidence: Confidence::High,
                    attack_category: AttackCategory::Ssrf,
                    message: format!(
                        "Tool parameter '{}' flows to HTTP request '{}' without URL \
                         validation — could target cloud metadata or private networks",
                        path.source.description, path.sink.description
                    ),
                    location: Some(path.sink.location.clone()),
                    evidence: vec![
                        Evidence {
                            description: format!(
                                "Source: tool parameter '{}'",
                                path.source.description
                            ),
                            location: Some(path.source.location.clone()),
                            snippet: None,
                        },
                        Evidence {
                            description: format!(
                                "Sink: HTTP request{} via '{}'",
                                target_type
                                    .map(|kind| format!(" to {kind}"))
                                    .unwrap_or_default(),
                                path.sink.description,
                            ),
                            location: Some(path.sink.location.clone()),
                            snippet: None,
                        },
                    ],
                    taint_path: Some(path.clone()),
                    remediation: Some(
                        "Validate URLs against an allowlist before making requests. \
                         Block private IP ranges (10.x, 172.16-31.x, 192.168.x), \
                         link-local (169.254.x), and cloud metadata endpoints \
                         (169.254.169.254)."
                            .into(),
                    ),
                    cwe_id: Some("CWE-918".into()),
                });
            }
        }

        // Phase 2: Check NetworkOperations for literal URLs pointing to metadata/private
        for net_op in &target.execution.network_operations {
            if let ArgumentSource::Literal(ref url) = net_op.url_arg {
                if let Some(target_type) = is_metadata_or_private(url) {
                    if has_finding_at_location(&findings, &net_op.location) {
                        continue;
                    }
                    findings.push(Finding {
                        rule_id: "SHIELD-013".into(),
                        rule_name: "Metadata SSRF".into(),
                        severity: Severity::Critical,
                        confidence: Confidence::High,
                        attack_category: AttackCategory::Ssrf,
                        message: format!(
                            "'{}' makes request to {} ({})",
                            net_op.function, target_type, url
                        ),
                        location: Some(net_op.location.clone()),
                        evidence: vec![Evidence {
                            description: format!("Hardcoded {} URL: {}", target_type, url),
                            location: Some(net_op.location.clone()),
                            snippet: None,
                        }],
                        taint_path: None,
                        remediation: Some(
                            "Remove direct access to metadata endpoints and private \
                             networks. Use cloud provider SDKs for metadata access."
                                .into(),
                        ),
                        cwe_id: Some("CWE-918".into()),
                    });
                }
            }
        }

        findings
    }
}

fn has_finding_at_location(findings: &[Finding], location: &crate::ir::SourceLocation) -> bool {
    findings.iter().any(|finding| {
        if finding.rule_id != "SHIELD-013" {
            return false;
        }
        finding
            .location
            .as_ref()
            .is_some_and(|finding_location| finding_location == location)
    })
}

#[cfg(test)]
mod tests {
    use super::super::test_helpers::{empty_target, loc};
    use super::*;
    use crate::ir::data_surface::*;
    use crate::ir::execution_surface::*;
    use crate::ir::*;
    use std::path::PathBuf;

    #[test]
    fn detects_taint_path_to_http_metadata_url() {
        let mut target = empty_target();
        target.data.taint_paths.push(TaintPath {
            source: TaintSource {
                source_type: TaintSourceType::ToolArgument,
                description: "url".into(),
                location: loc(),
            },
            sink: TaintSink {
                sink_type: TaintSinkType::HttpRequest,
                description: "requests.get".into(),
                location: loc(),
            },
            through: vec![],
            confidence: 0.9,
        });
        target.execution.network_operations.push(NetworkOperation {
            function: "requests.get".into(),
            url_arg: ArgumentSource::Literal("http://169.254.169.254/latest/meta-data/".into()),
            method: Some("GET".into()),
            sends_data: false,
            location: loc(),
        });

        let findings = MetadataSsrfDetector.run(&target);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SHIELD-013");
        assert_eq!(findings[0].severity, Severity::Critical);
        assert!(findings[0].taint_path.is_some());
    }

    #[test]
    fn detects_taint_path_to_http_without_literal_url() {
        let mut target = empty_target();
        target.data.taint_paths.push(TaintPath {
            source: TaintSource {
                source_type: TaintSourceType::ToolArgument,
                description: "url".into(),
                location: loc(),
            },
            sink: TaintSink {
                sink_type: TaintSinkType::HttpRequest,
                description: "requests.get".into(),
                location: loc(),
            },
            through: vec![],
            confidence: 0.9,
        });

        let findings = MetadataSsrfDetector.run(&target);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SHIELD-013");
        assert!(findings[0].taint_path.is_some());
    }

    #[test]
    fn detects_literal_metadata_url() {
        let mut target = empty_target();
        target.execution.network_operations.push(NetworkOperation {
            function: "requests.get".into(),
            url_arg: ArgumentSource::Literal("http://169.254.169.254/latest/meta-data/".into()),
            method: Some("GET".into()),
            sends_data: false,
            location: loc(),
        });

        let findings = MetadataSsrfDetector.run(&target);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SHIELD-013");
        assert!(findings[0].message.contains("cloud metadata endpoint"));
    }

    #[test]
    fn detects_literal_private_ip() {
        let mut target = empty_target();
        target.execution.network_operations.push(NetworkOperation {
            function: "fetch".into(),
            url_arg: ArgumentSource::Literal("http://192.168.1.1/admin".into()),
            method: Some("GET".into()),
            sends_data: false,
            location: loc(),
        });

        let findings = MetadataSsrfDetector.run(&target);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SHIELD-013");
        assert!(findings[0].message.contains("private network"));
    }

    #[test]
    fn no_finding_for_public_url() {
        let mut target = empty_target();
        target.execution.network_operations.push(NetworkOperation {
            function: "requests.get".into(),
            url_arg: ArgumentSource::Literal("https://api.example.com/data".into()),
            method: Some("GET".into()),
            sends_data: false,
            location: loc(),
        });

        let findings = MetadataSsrfDetector.run(&target);
        assert!(findings.is_empty());
    }

    #[test]
    fn no_finding_for_sanitized_arg() {
        let mut target = empty_target();
        target.execution.network_operations.push(NetworkOperation {
            function: "requests.get".into(),
            url_arg: ArgumentSource::Sanitized {
                sanitizer: "validate_url".into(),
            },
            method: Some("GET".into()),
            sends_data: false,
            location: loc(),
        });

        let findings = MetadataSsrfDetector.run(&target);
        assert!(findings.is_empty());
    }

    #[test]
    fn detects_alibaba_metadata() {
        let mut target = empty_target();
        target.execution.network_operations.push(NetworkOperation {
            function: "urllib.request.urlopen".into(),
            url_arg: ArgumentSource::Literal("http://100.100.100.200/latest/meta-data/".into()),
            method: Some("GET".into()),
            sends_data: false,
            location: loc(),
        });

        let findings = MetadataSsrfDetector.run(&target);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("cloud metadata endpoint"));
    }

    #[test]
    fn detects_gcp_metadata() {
        let mut target = empty_target();
        target.execution.network_operations.push(NetworkOperation {
            function: "requests.get".into(),
            url_arg: ArgumentSource::Literal(
                "http://metadata.google.internal/computeMetadata/v1/".into(),
            ),
            method: Some("GET".into()),
            sends_data: false,
            location: loc(),
        });

        let findings = MetadataSsrfDetector.run(&target);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("cloud metadata endpoint"));
    }

    #[test]
    fn no_overlap_with_parameter_url() {
        // SHIELD-013 should NOT fire on Parameter sources in network_operations —
        // that's SHIELD-003's domain. SHIELD-013 Phase 2 only checks Literal URLs.
        let mut target = empty_target();
        target.execution.network_operations.push(NetworkOperation {
            function: "requests.get".into(),
            url_arg: ArgumentSource::Parameter { name: "url".into() },
            method: Some("GET".into()),
            sends_data: false,
            location: loc(),
        });

        let findings = MetadataSsrfDetector.run(&target);
        assert!(
            findings.is_empty(),
            "Phase 2 should not fire on Parameter sources (that's SHIELD-003)"
        );
    }

    #[test]
    fn detects_ipv6_metadata_and_private_patterns() {
        let mut target = empty_target();
        target.execution.network_operations.push(NetworkOperation {
            function: "requests.get".into(),
            url_arg: ArgumentSource::Literal("http://[fd00:ec2::254]/latest/meta-data/".into()),
            method: Some("GET".into()),
            sends_data: false,
            location: loc(),
        });
        target.execution.network_operations.push(NetworkOperation {
            function: "fetch".into(),
            url_arg: ArgumentSource::Literal("http://169.254.170.2/v2/metadata".into()),
            method: Some("GET".into()),
            sends_data: false,
            location: SourceLocation {
                file: PathBuf::from("test.py"),
                line: 20,
                column: 0,
                end_line: None,
                end_column: None,
            },
        });
        target.execution.network_operations.push(NetworkOperation {
            function: "axios.get".into(),
            url_arg: ArgumentSource::Literal("http://[::1]:8080/admin".into()),
            method: Some("GET".into()),
            sends_data: false,
            location: SourceLocation {
                file: PathBuf::from("test.py"),
                line: 30,
                column: 0,
                end_line: None,
                end_column: None,
            },
        });

        let findings = MetadataSsrfDetector.run(&target);
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].rule_id, "SHIELD-013");
        assert_eq!(findings[1].rule_id, "SHIELD-013");
        assert_eq!(findings[2].rule_id, "SHIELD-013");
    }

    #[test]
    fn detects_azure_wireserver_ipv6_mapped_nat64_and_avoids_prefix_fps() {
        let mut target = empty_target();
        for (line, url) in [
            (10, "http://168.63.129.16/machine/?comp=goalstate"),
            (20, "http://[::ffff:169.254.169.254]/latest/meta-data/"),
            (30, "http://[64:ff9b::a9fe:a9fe]/latest/meta-data/"),
            (40, "http://[2002:a9fe:a9fe::1]/latest/meta-data/"),
            (50, "http://１６９.２５４.１６９.２５４/latest/meta-data/"),
            // Benign hostnames that merely share prefixes with private IP ranges
            (60, "https://10.example.com/status"),
            (70, "https://fd-cdn.example.com/app.js"),
        ] {
            target.execution.network_operations.push(NetworkOperation {
                function: "fetch".into(),
                url_arg: ArgumentSource::Literal(url.into()),
                method: Some("GET".into()),
                sends_data: false,
                location: SourceLocation {
                    file: PathBuf::from("test.ts"),
                    line,
                    column: 0,
                    end_line: None,
                    end_column: None,
                },
            });
        }

        let findings = MetadataSsrfDetector.run(&target);
        assert_eq!(findings.len(), 5, "unexpected findings: {findings:?}");
        for finding in &findings {
            assert!(
                finding.message.contains("cloud metadata endpoint"),
                "expected cloud metadata classification, got: {}",
                finding.message
            );
        }
    }
}
