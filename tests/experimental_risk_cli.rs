use std::process::Command;

fn scan(arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .args(arguments)
        .output()
        .expect("run agentshield")
}

#[test]
fn default_json_contract_has_no_risk_assessment() {
    let output = scan(&[
        "scan",
        "tests/fixtures/mcp_servers/safe_calculator",
        "--format",
        "json",
    ]);
    assert!(output.status.success());

    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse default JSON");
    assert!(report.get("risk_assessment").is_none());
}

#[test]
fn opt_in_json_is_informational_bounded_and_policy_neutral() {
    let output = scan(&[
        "scan",
        "tests/fixtures/mcp_servers/vuln_cmd_inject",
        "--format",
        "json",
        "--experimental-risk",
    ]);
    assert_eq!(output.status.code(), Some(1));

    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse experimental JSON");
    assert_eq!(report["verdict"]["pass"], false);
    assert_eq!(report["risk_assessment"]["status"], "informational");
    assert_eq!(
        report["risk_assessment"]["model_version"],
        "agentshield-risk-v1"
    );
    assert!(report["risk_assessment"]["score"].as_u64().is_some());
    assert!(
        report["risk_assessment"]["contributions"]
            .as_array()
            .expect("contributions array")
            .len()
            <= 50
    );
    assert_eq!(
        report["risk_assessment"]["interpretation"],
        "Prioritization index only; not a probability, percentage, grade, or policy verdict."
    );
}

#[test]
fn opt_in_console_keeps_verdict_primary_and_labels_risk_informational() {
    let output = scan(&[
        "scan",
        "tests/fixtures/mcp_servers/safe_calculator",
        "--experimental-risk",
    ]);
    assert!(output.status.success());

    let rendered = String::from_utf8_lossy(&output.stdout);
    let verdict_position = rendered
        .find("No security findings detected.")
        .or_else(|| rendered.find("PASS"))
        .expect("console verdict");
    let risk_position = rendered
        .find("Experimental risk assessment (informational)")
        .expect("experimental risk heading");
    assert!(verdict_position < risk_position);
    assert!(rendered.contains("Model: agentshield-risk-v1"));
    assert!(rendered.contains("Interpretation: Prioritization index only"));
}

#[test]
fn unsupported_and_conflicting_output_modes_are_rejected() {
    let sarif = scan(&[
        "scan",
        "tests/fixtures/mcp_servers/safe_calculator",
        "--format",
        "sarif",
        "--experimental-risk",
    ]);
    assert_eq!(sarif.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&sarif.stderr).contains("supports only console and JSON output")
    );

    let explain = scan(&[
        "scan",
        "tests/fixtures/mcp_servers/safe_calculator",
        "--explain",
        "--experimental-risk",
    ]);
    assert_eq!(explain.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&explain.stderr).contains("separate output modes"));
}

#[test]
fn experimental_risk_json_preserves_custom_rule_owasp_mcp() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("pkg");
    let rules_dir = dir.path().join("rules");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::create_dir_all(&rules_dir).unwrap();
    std::fs::write(target.join("mcp.json"), "{}").unwrap();
    std::fs::write(
        target.join("server.py"),
        "from mcp.server.fastmcp import FastMCP\nDANGEROUS_MARKER = 'trigger'\n",
    )
    .unwrap();
    std::fs::write(
        rules_dir.join("custom.yaml"),
        concat!(
            "id: CUSTOM-001\n",
            "name: Custom Marker\n",
            "description: Detect custom marker\n",
            "severity: medium\n",
            "attack_category: prompt_injection_surface\n",
            "owasp_mcp: MCP06\n",
            "match:\n",
            "  regex: DANGEROUS_MARKER\n",
            "  message: Found custom marker\n",
        ),
    )
    .unwrap();

    let normal = scan(&[
        "scan",
        target.to_str().unwrap(),
        "--rules-dir",
        rules_dir.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert!(
        normal.status.success(),
        "{}",
        String::from_utf8_lossy(&normal.stderr)
    );
    let risk = scan(&[
        "scan",
        target.to_str().unwrap(),
        "--rules-dir",
        rules_dir.to_str().unwrap(),
        "--format",
        "json",
        "--experimental-risk",
    ]);
    assert!(
        risk.status.success(),
        "{}",
        String::from_utf8_lossy(&risk.stderr)
    );

    let normal_json: serde_json::Value = serde_json::from_slice(&normal.stdout).unwrap();
    let risk_json: serde_json::Value = serde_json::from_slice(&risk.stdout).unwrap();
    let normal_finding = normal_json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "CUSTOM-001")
        .expect("CUSTOM-001 in normal JSON");
    let risk_finding = risk_json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "CUSTOM-001")
        .expect("CUSTOM-001 in experimental-risk JSON");
    assert_eq!(normal_finding["owasp_mcp"], "MCP06");
    assert_eq!(risk_finding["owasp_mcp"], "MCP06");
}
