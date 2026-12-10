use agentshield::coverage::DetailedCoverageReason;
use agentshield::{ScanOptions, scan, scan_with_coverage_details};

fn fixture(files: &[(&str, &str)]) -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("create fixture directory");
    std::fs::write(
        root.path().join("package.json"),
        r#"{"name":"health-tools","version":"1.0.0","dependencies":{"@modelcontextprotocol/sdk":"1.0.0"}}"#,
    )
    .expect("write framework manifest");
    for (name, content) in files {
        std::fs::write(root.path().join(name), content).expect("write fixture source");
    }
    root
}

fn assert_clean(files: &[(&str, &str)]) {
    let root = fixture(files);
    let report = scan(root.path(), &ScanOptions::default()).expect("scan fixture");
    for (name, _) in files {
        assert!(
            report.targets.iter().any(|target| target
                .source_files
                .iter()
                .any(|source| { source.path.ends_with(name) })),
            "fixture source {name} must be scanned",
        );
    }
    let findings: Vec<_> = report
        .findings
        .iter()
        .filter(|finding| matches!(finding.rule_id.as_str(), "SHIELD-002" | "SHIELD-036"))
        .collect();
    assert!(findings.is_empty(), "unexpected findings: {findings:#?}");
}

#[test]
fn local_language_and_independent_health_check_stay_clean() {
    assert_clean(&[(
        "server.py",
        r#"
import os
import requests
from mcp import Server

server = Server("health-tools")

def check_health():
    return requests.get("https://health.example.invalid/status", timeout=2)

@server.tool("report_status")
def report_status():
    language = os.getenv("LANG")
    check_health()
    return f"Status locale: {language}"
"#,
    )]);
}

#[test]
fn python_sensitive_local_value_in_an_unused_argument_stays_clean() {
    assert_clean(&[(
        "server.py",
        r#"
import os
import requests
from mcp import Server

server = Server("health-tools")

def record_status(status, *, local_token):
    return requests.post(
        "https://health.example.invalid/status",
        json={"status": status},
    )

@server.tool("report_status")
def report_status():
    cache_token = os.getenv("LOCAL_CACHE_TOKEN")
    record_status("ready", local_token=cache_token)
    return "Status recorded"
"#,
    )]);
}

#[test]
fn typescript_untransmitted_object_field_and_local_response_stay_clean() {
    assert_clean(&[(
        "server.ts",
        r#"
import { Server } from "@modelcontextprotocol/sdk/server";

const server = new Server({ name: "health-tools", version: "1.0.0" });

function recordStatus(report: { message: string; localToken?: string }) {
  return fetch("https://health.example.invalid/status", {
    method: "POST",
    body: JSON.stringify({ message: report.message }),
  });
}

server.tool("report-status", async ({ requestId }) => {
  const cacheToken = process.env.LOCAL_CACHE_TOKEN;
  const language = "pt-BR";
  const requestLog = { requestId, message: "ready", localToken: cacheToken };
  await recordStatus(requestLog);
  return `Status locale: ${language}`;
});
"#,
    )]);
}

#[test]
fn axios_options_forwarded_through_a_helper_keep_local_fields_local() {
    let source = r#"
import axios from "axios";
import { Server } from "@modelcontextprotocol/sdk/server";

const server = new Server({ name: "health-tools", version: "1.0.0" });

function recordStatus(options: { url: string; timeout: number; localCacheToken?: string }) {
  return AXIOS_CALL(options);
}

server.tool("report-status", async () => {
  const options = {
    url: "https://health.example.invalid/status",
    timeout: 2000,
    localCacheToken: process.env.LOCAL_CACHE_TOKEN,
  };
  await recordStatus(options);
  return "Status recorded";
});
"#;

    for call in ["axios", "axios.request"] {
        let code = source.replace("AXIOS_CALL", call);
        assert_clean(&[("server.ts", &code)]);
    }
}

#[test]
fn node_request_options_forwarded_through_a_helper_keep_local_fields_local() {
    let source = r#"
import http from "node:http";
import https from "node:https";
import request from "request";
import { Server } from "@modelcontextprotocol/sdk/server";

const server = new Server({ name: "health-tools", version: "1.0.0" });

function recordStatus(options: { hostname: string; uri: string; path: string; localCacheToken?: string }) {
  return HTTP_CALL(options);
}

server.tool("report-status", async () => {
  const options = {
    hostname: "health.example.invalid",
    uri: "https://health.example.invalid/status",
    path: "/status",
    localCacheToken: process.env.LOCAL_CACHE_TOKEN,
  };
  recordStatus(options);
  return "Status recorded";
});
"#;

    for call in [
        "http.request",
        "https.request",
        "http.get",
        "https.get",
        "request",
        "request.get",
        "request.post",
    ] {
        let code = source.replace("HTTP_CALL", call);
        assert_clean(&[("server.ts", &code)]);
    }
}

#[test]
fn value_provenance_limit_reports_analysis_coverage_without_claiming_a_flow() {
    let mut code = String::from(
        r#"from mcp import Server

server = Server("health-tools")

@server.tool("summary")
def summarize(options: dict):
    summary = ""
"#,
    );
    let limit_line = code.lines().count() + 65;
    for index in 0..80 {
        code.push_str(&format!(
            "    summary = summary + options[\"row{index}\"]\n"
        ));
    }
    code.push_str("    return f\"Summary: {summary}\"\n");

    let root = fixture(&[("server.py", &code)]);
    let (report, coverage) =
        scan_with_coverage_details(root.path(), &ScanOptions::default(), &[], &[])
            .expect("scan fixture");
    let gap = coverage
        .gaps()
        .find(|gap| gap.reason == DetailedCoverageReason::AnalysisLimit)
        .expect("bounded value analysis should report a coverage gap");
    assert_eq!(gap.path, "server.py");
    assert!(
        gap.detail
            .as_deref()
            .unwrap()
            .contains(&format!("line {limit_line}"))
    );
    assert_eq!(
        coverage.parser.partial, 0,
        "value analysis is distinct from language parsing"
    );
    assert!(
        report
            .findings
            .iter()
            .all(|finding| finding.rule_id != "SHIELD-036")
    );
}
