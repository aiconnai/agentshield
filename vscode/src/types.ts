/**
 * TypeScript interfaces mirroring AgentShield's Rust JSON output.
 *
 * Source: src/rules/finding.rs, src/output/json.rs, src/rules/policy.rs
 *
 * Coordinate system:
 *   - line: 1-based (subtract 1 for VS Code Position)
 *   - column: 0-based (use directly for VS Code Position)
 */

export interface ScanSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface CoverageEntry {
  path: string;
  reason: string;
  detail?: string | null;
}

export interface ScanCoverage {
  skipped_total: number;
  skipped_truncated?: boolean;
  skipped: CoverageEntry[];
  parser?: Record<string, unknown>;
  artifacts_read?: number;
  lockfiles_detected?: number;
  load_work?: Record<string, unknown>;
}

export interface AgentShieldReport {
  schema_version?: string;
  tool_version?: string;
  target?: string;
  scan_root?: string;
  generated_at?: string;
  summary?: ScanSummary;
  findings: Finding[];
  verdict: PolicyVerdict;
  coverage?: ScanCoverage;
}

export interface ScanStatus {
  schema_version: string;
  outcome: "passed" | "failed_policy" | "no_adapter" | "scan_error";
  exit_code: number;
  finding_count: number;
}

export type ScanResult =
  | { kind: "report"; report: AgentShieldReport }
  | { kind: "no_adapter"; message: string }
  | { kind: "error"; message: string };

export interface Finding {
  rule_id: string;
  rule_name: string;
  severity: Severity;
  confidence: "low" | "medium" | "high";
  attack_category: AttackCategory;
  message: string;
  location: SourceLocation | null;
  evidence: Evidence[];
  taint_path: unknown | null;
  remediation: string | null;
  cwe_id: string | null;
  /** Stable 64-char SHA-256 hex fingerprint; present in JSON output only. */
  fingerprint: string | null;
  /** OWASP MCP Top 10 identifier when mapped (e.g. "MCP05"). */
  owasp_mcp?: string;
  /** Whether AgentShield has a deterministic autofix for this finding. */
  autofixable?: boolean;
}

export interface SourceLocation {
  file: string;
  line: number;
  column: number;
  end_line: number | null;
  end_column: number | null;
}

export interface Evidence {
  description: string;
  location: SourceLocation | null;
  snippet: string | null;
}

export interface PolicyVerdict {
  pass: boolean;
  total_findings: number;
  effective_findings: number;
  highest_severity: Severity | null;
  fail_threshold: string;
}

export type AttackCategory =
  | "command_injection"
  | "code_injection"
  | "credential_exfiltration"
  | "ssrf"
  | "arbitrary_file_access"
  | "supply_chain"
  | "self_modification"
  | "prompt_injection_surface"
  | "excessive_permissions"
  | "data_exfiltration"
  | "capability_mismatch"
  | "sql_injection";

export type Severity = "info" | "low" | "medium" | "high" | "critical";
