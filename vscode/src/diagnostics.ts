import * as vscode from "vscode";
import { Finding, Severity, AgentShieldReport } from "./types";
import { resolveFilePath } from "./scanner";

const RULES_URL =
  "https://github.com/aiconnai/agentshield/blob/main/docs/RULES.md";

/**
 * Map AgentShield severity to VS Code DiagnosticSeverity.
 */
function mapSeverity(severity: Severity): vscode.DiagnosticSeverity {
  switch (severity) {
    case "critical":
    case "high":
      return vscode.DiagnosticSeverity.Error;
    case "medium":
      return vscode.DiagnosticSeverity.Warning;
    case "low":
    case "info":
      return vscode.DiagnosticSeverity.Information;
  }
}

/**
 * Create a VS Code Range from an AgentShield SourceLocation.
 *
 * AgentShield: line is 1-based, column is 0-based.
 * VS Code:     line is 0-based, column is 0-based.
 */
function makeRange(
  line: number,
  column: number,
  endLine: number | null,
  endColumn: number | null
): vscode.Range {
  const startLine = Math.max(0, line - 1);
  const startCol = Math.max(0, column);
  const eLine = endLine != null ? Math.max(0, endLine - 1) : startLine;
  const eCol = endColumn != null ? endColumn : startCol + 80;
  return new vscode.Range(startLine, startCol, eLine, eCol);
}

interface DiagnosticContext {
  id: number;
  finding: Finding;
  readonly revision?: { document: vscode.TextDocument; version: number };
}

let nextDiagnosticId = 0;
export const diagnosticContext = new WeakMap<vscode.Diagnostic, DiagnosticContext>();

export interface DiagnosticsUpdateSummary {
  publishedCount: number;
  locationlessCount: number;
  locationlessFindings: Finding[];
}

/**
 * Convert a single Finding into a VS Code Diagnostic.
 */
export function findingToDiagnostic(
  finding: Finding,
  document?: vscode.TextDocument,
  fallbackFile?: string
): vscode.Diagnostic {
  const loc = finding.location;
  const range = loc
    ? makeRange(loc.line, loc.column, loc.end_line, loc.end_column)
    : new vscode.Range(0, 0, 0, 0);

  const diag = new vscode.Diagnostic(
    range,
    `[${finding.rule_id}] ${finding.message}`,
    mapSeverity(finding.severity)
  );

  diag.source = "AgentShield";
  diagnosticContext.set(diag, {
    id: nextDiagnosticId++,
    finding,
    revision: document ? { document, version: document.version } : undefined,
  });
  diag.code = {
    value: finding.rule_id,
    target: vscode.Uri.parse(RULES_URL),
  };

  // Attach remediation as related information
  const remediationFile = loc?.file ?? fallbackFile;
  if (finding.remediation && remediationFile) {
    diag.relatedInformation = [
      new vscode.DiagnosticRelatedInformation(
        new vscode.Location(
          vscode.Uri.file(remediationFile),
          new vscode.Position(loc ? Math.max(0, loc.line - 1) : 0, loc ? loc.column : 0)
        ),
        `Fix: ${finding.remediation}`
      ),
    ];
  }

  // Add evidence as additional related information
  for (const ev of finding.evidence) {
    if (ev.location) {
      diag.relatedInformation = diag.relatedInformation || [];
      diag.relatedInformation.push(
        new vscode.DiagnosticRelatedInformation(
          new vscode.Location(
            vscode.Uri.file(ev.location.file),
            new vscode.Position(
              Math.max(0, ev.location.line - 1),
              ev.location.column
            )
          ),
          ev.description
        )
      );
    }
  }

  return diag;
}

/**
 * Update the diagnostic collection with findings from a scan report.
 *
 * Locationless workspace-level findings (e.g. SHIELD-008) are published on the
 * workspace URI without an editor revision so the Problems panel stays
 * reconciled with the status bar count.
 */
export function updateDiagnostics(
  report: AgentShieldReport,
  collection: vscode.DiagnosticCollection,
  workspacePath: string,
  scannedVersions: ReadonlyMap<vscode.TextDocument, number>,
  invalidatedPaths: ReadonlySet<string>,
  clearExisting = true
): DiagnosticsUpdateSummary {
  if (clearExisting) {
    collection.clear();
  }

  // Group findings by absolute file path
  const byFile = new Map<string, vscode.Diagnostic[]>();
  const documents = new Map(vscode.workspace.textDocuments
    .filter((document) => document.uri.scheme === "file")
    .map((document) => [document.uri.fsPath, document]));
  const locationlessFindings: Finding[] = [];
  let publishedCount = 0;

  for (const finding of report.findings) {
    if (!finding.location) {
      const workspaceAbs = vscode.Uri.file(workspacePath).fsPath;
      const diag = findingToDiagnostic(finding, undefined, workspaceAbs);
      const existing = byFile.get(workspaceAbs) || [];
      existing.push(diag);
      byFile.set(workspaceAbs, existing);
      locationlessFindings.push(finding);
      publishedCount++;
      continue;
    }

    const absPath = vscode.Uri.file(resolveFilePath(finding.location.file, workspacePath)).fsPath;
    const document = documents.get(absPath);
    const scannedVersion = document && scannedVersions.get(document);
    if (
      invalidatedPaths.has(absPath)
      || document?.isDirty
      || (scannedVersion !== undefined && document?.version !== scannedVersion)
    ) {
      continue;
    }
    // Update the file path in-place so related info uses absolute path
    finding.location.file = absPath;

    // Only documents open for the whole scan have a verified editor revision.
    const diag = findingToDiagnostic(finding, scannedVersion === undefined ? undefined : document);
    const existing = byFile.get(absPath) || [];
    existing.push(diag);
    byFile.set(absPath, existing);
    publishedCount++;
  }

  for (const [file, diags] of byFile) {
    collection.set(vscode.Uri.file(file), diags);
  }

  return {
    publishedCount,
    locationlessCount: locationlessFindings.length,
    locationlessFindings,
  };
}
