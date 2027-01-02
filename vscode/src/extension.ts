import { dirname } from "path";
import * as vscode from "vscode";
import { readCliVersion, runScan, runScanDetailed, runFix, runSuppress } from "./scanner";
import { diagnosticContext, updateDiagnostics } from "./diagnostics";
import { AgentShieldCodeActionProvider } from "./codeActions";
import type { ScanCoverage, ScanResult } from "./types";

let scanTimer: ReturnType<typeof setTimeout> | undefined;
let activeScanChanges: Set<string> | undefined;
let rescanPending = false;

/**
 * Count real coverage gaps (excluding deliberately `pruned` directories).
 * When the skipped list was truncated by the CLI cap, preserves the lower
 * bound of unreported gaps from `skipped_total`.
 */
export function countCoverageGaps(coverage?: ScanCoverage): number {
  if (!coverage || coverage.skipped_total <= 0) {
    return 0;
  }
  const skipped = Array.isArray(coverage.skipped) ? coverage.skipped : [];
  const visibleGaps = skipped.filter((entry) => entry.reason !== "pruned").length;
  const hiddenEntries = Math.max(0, coverage.skipped_total - skipped.length);
  return visibleGaps + hiddenEntries;
}

function resolveWorkspaceRoot(
  uri: vscode.Uri | undefined,
  workspaceFolders: readonly vscode.WorkspaceFolder[]
): string {
  if (uri && typeof vscode.workspace.getWorkspaceFolder === "function") {
    const matched = vscode.workspace.getWorkspaceFolder(uri);
    if (matched) {
      return matched.uri.fsPath;
    }
  }
  return workspaceFolders[0].uri.fsPath;
}

export function activate(context: vscode.ExtensionContext): void {
  const diagnostics = vscode.languages.createDiagnosticCollection("agentshield");
  const output = vscode.window.createOutputChannel("AgentShield");
  const statusBar = vscode.window.createStatusBarItem(
    vscode.StatusBarAlignment.Left,
    100
  );
  statusBar.command = "agentshield.scan";
  statusBar.text = "$(shield) AgentShield";
  statusBar.show();

  context.subscriptions.push(diagnostics, output, statusBar);

  // Register Code Action Provider for all common files
  const selector: vscode.DocumentSelector = [
    { scheme: "file", language: "python" },
    { scheme: "file", language: "typescript" },
    { scheme: "file", language: "javascript" },
    { scheme: "file", language: "json" },
    { scheme: "file", language: "yaml" },
    { scheme: "file", language: "toml" },
    { scheme: "file", language: "markdown" },
    { scheme: "file", pattern: "**/{requirements.txt,*.requirements.txt}" },
  ];

  context.subscriptions.push(
    vscode.languages.registerCodeActionsProvider(
      selector,
      new AgentShieldCodeActionProvider(),
      {
        providedCodeActionKinds: AgentShieldCodeActionProvider.providedCodeActionKinds,
      }
    )
  );

  // Command: manual scan
  context.subscriptions.push(
    vscode.commands.registerCommand("agentshield.scan", () =>
      scan(diagnostics, output, statusBar)
    )
  );

  // Command: fix workspace
  context.subscriptions.push(
    vscode.commands.registerCommand("agentshield.fix", async () => {
      const workspaceFolders = vscode.workspace.workspaceFolders;
      if (!workspaceFolders || workspaceFolders.length === 0) {
        return;
      }
      const workspacePath = workspaceFolders[0].uri.fsPath;
      vscode.window.showInformationMessage("AgentShield: Running automated remediation...");
      const result = await runFix(workspacePath, output);
      if (result.success) {
        vscode.window.showInformationMessage("AgentShield: Remediation completed.");
        await scan(diagnostics, output, statusBar);
      } else {
        vscode.window.showErrorMessage(`AgentShield: ${result.message}`);
      }
    })
  );

  // Command: fix specific finding (invoked from Code Action)
  context.subscriptions.push(
    vscode.commands.registerCommand(
      "agentshield.fixFinding",
      async (filePath: string, diagnosticId: number) => {
        const document = vscode.workspace.textDocuments.find((doc) =>
          doc.uri.scheme === "file" && doc.uri.fsPath === filePath
        );
        if (document?.isDirty) {
          vscode.window.showErrorMessage(
            "AgentShield: Save the file and rescan before applying a fix."
          );
          return;
        }
        const entry = document && diagnostics.get(document.uri)
          ?.map((diagnostic) => diagnosticContext.get(diagnostic))
          .find((candidate) => candidate?.id === diagnosticId);
        if (
          !entry?.finding.fingerprint
          || !entry.finding.location
          || entry.revision?.document !== document
          || entry.revision?.version !== document?.version
        ) {
          vscode.window.showErrorMessage("AgentShield: Rescan and select a current finding.");
          return;
        }

        const workspaceFolders = vscode.workspace.workspaceFolders;
        const workspacePath = workspaceFolders && workspaceFolders.length > 0
          ? resolveWorkspaceRoot(document?.uri, workspaceFolders)
          : dirname(filePath);
        const { rule_id: ruleId, fingerprint, location: { line } } = entry.finding;
        const result = await runFix(workspacePath, output, { filePath, ruleId, fingerprint, line });
        if (result.success) {
          vscode.window.showInformationMessage(`AgentShield: Applied fix for ${ruleId}.`);
          await scan(diagnostics, output, statusBar);
        } else {
          vscode.window.showErrorMessage(`AgentShield: ${result.message}`);
        }
      }
    )
  );

  context.subscriptions.push(
    vscode.workspace.onDidChangeTextDocument(({ document, contentChanges }) => {
      if (document.uri.scheme === "file" && contentChanges.length > 0) {
        diagnostics.delete(document.uri);
        activeScanChanges?.add(document.uri.fsPath);
      }
    })
  );

  // Revalidate unbound diagnostics (scanned while file was closed) when the file is opened
  if (typeof vscode.workspace.onDidOpenTextDocument === "function") {
    context.subscriptions.push(
      vscode.workspace.onDidOpenTextDocument((document) => {
        if (document.uri.scheme !== "file" || document.isDirty) {
          return;
        }
        const existing = diagnostics.get(document.uri);
        const hasUnbound = existing?.some(
          (diagnostic) => diagnosticContext.get(diagnostic)?.revision === undefined
        );
        if (hasUnbound) {
          void scan(diagnostics, output, statusBar);
        }
      })
    );
  }

  // Command: suppress finding
  context.subscriptions.push(
    vscode.commands.registerCommand(
      "agentshield.suppressFinding",
      async (arg: vscode.Diagnostic | string, ruleId?: string) => {
        const workspaceFolders = vscode.workspace.workspaceFolders;
        if (!workspaceFolders || workspaceFolders.length === 0) {
          return;
        }
        const activeUri = vscode.window.activeTextEditor?.document.uri;
        const workspacePath = resolveWorkspaceRoot(activeUri, workspaceFolders);

        let fingerprint = "";
        let rule = ruleId || "finding";

        if (typeof arg === "string") {
          fingerprint = arg;
        }

        if (!fingerprint) {
          vscode.window.showErrorMessage("AgentShield: Unable to determine finding fingerprint for suppression.");
          return;
        }

        const reason = await vscode.window.showInputBox({
          prompt: `Reason for suppressing ${rule} (${fingerprint.slice(0, 8)})`,
          placeHolder: "e.g., Reviewed and accepted business risk / test fixture",
          validateInput: (val) => (val && val.trim().length > 0 ? null : "Reason is required"),
        });

        if (!reason) {
          return;
        }

        const result = await runSuppress(workspacePath, output, fingerprint, reason.trim());
        if (result.success) {
          vscode.window.showInformationMessage(`AgentShield: Suppressed ${rule}.`);
          await scan(diagnostics, output, statusBar);
        } else {
          vscode.window.showErrorMessage(`AgentShield: ${result.message}`);
        }
      }
    )
  );

  // Auto-scan on save (debounced)
  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument(() => {
      const config = vscode.workspace.getConfiguration("agentshield");
      if (!config.get<boolean>("scanOnSave", true)) {
        return;
      }
      if (scanTimer) {
        clearTimeout(scanTimer);
      }
      scanTimer = setTimeout(() => scan(diagnostics, output, statusBar), 1500);
    })
  );

  // Scan on workspace open
  const config = vscode.workspace.getConfiguration("agentshield");
  if (config.get<boolean>("scanOnOpen", true)) {
    scan(diagnostics, output, statusBar);
  }
}

async function scan(
  diagnostics: vscode.DiagnosticCollection,
  output: vscode.OutputChannel,
  statusBar: vscode.StatusBarItem
): Promise<void> {
  const workspaceFolders = vscode.workspace.workspaceFolders;
  if (!workspaceFolders || workspaceFolders.length === 0) {
    return;
  }

  if (activeScanChanges) {
    rescanPending = true;
    return;
  }
  const openDocuments = vscode.workspace.textDocuments.filter((document) => document.uri.scheme === "file");
  const scannedVersions = new Map(openDocuments.map((document) => [document, document.version]));
  const changedFiles = new Set(openDocuments
    .filter((document) => document.isDirty)
    .map((document) => document.uri.fsPath));
  activeScanChanges = changedFiles;

  statusBar.text = "$(sync~spin) AgentShield...";
  statusBar.tooltip = workspaceFolders.length > 1
    ? `Scanning ${workspaceFolders.length} workspace folders for security issues...`
    : "Scanning for security issues...";

  try {
    let version: string | undefined;
    let totalFindings = 0;
    let totalLocationless = 0;
    let totalCoverageGaps = 0;
    let allPassed = true;
    let reportCount = 0;
    let noAdapterCount = 0;
    let errorCount = 0;
    const folderNotes: string[] = [];
    const reports: Array<{ workspacePath: string; folderName: string; report: NonNullable<Extract<ScanResult, { kind: "report" }>["report"]> }> = [];

    for (const folder of workspaceFolders) {
      const workspacePath = folder.uri.fsPath;
      const folderName = folder.name || workspacePath;
      const scanResult: ScanResult = typeof runScanDetailed === "function"
        ? await runScanDetailed(workspacePath, output)
        : await runScan(workspacePath, output).then((report) =>
            report
              ? { kind: "report" as const, report }
              : { kind: "error" as const, message: "Scan failed — check Output panel" }
          );

      if (scanResult.kind === "no_adapter") {
        noAdapterCount++;
        folderNotes.push(`${folderName}: no target`);
        continue;
      }
      if (scanResult.kind === "error") {
        errorCount++;
        folderNotes.push(`${folderName}: scan error`);
        continue;
      }

      const { report } = scanResult;
      reportCount++;
      if (!version && report.tool_version) {
        version = report.tool_version;
        output.appendLine(`AgentShield CLI: ${report.tool_version}`);
      }
      reports.push({ workspacePath, folderName, report });
      const folderGaps = countCoverageGaps(report.coverage);
      totalCoverageGaps += folderGaps;
      if (folderGaps > 0) {
        output.appendLine(
          `Coverage gaps in ${folderName}: ${folderGaps} path(s) were not fully scanned`
        );
      }
      if (!report.verdict.pass) {
        allPassed = false;
      }
      totalFindings += report.verdict.effective_findings;
      folderNotes.push(
        `${folderName}: ${report.verdict.effective_findings} finding(s)${folderGaps > 0 ? `, ${folderGaps} gap(s)` : ""}`
      );
    }

    if (!version) {
      version = await readCliVersion(workspaceFolders[0].uri.fsPath, output);
    }
    const label = version ? `AgentShield ${version}` : "AgentShield";

    if (reportCount === 0 && errorCount === 0 && noAdapterCount > 0) {
      statusBar.text = `$(info) ${label}: No target`;
      statusBar.tooltip = "No supported AI agent framework detected in this workspace — click to rescan";
      statusBar.color = undefined;
      diagnostics.clear();
      return;
    }

    if (reportCount === 0) {
      statusBar.text = `$(error) ${label}`;
      statusBar.tooltip = "Scan failed — previous findings preserved; check Output panel";
      return;
    }

    diagnostics.clear();
    for (const { workspacePath, report } of reports) {
      const summary = updateDiagnostics(
        report,
        diagnostics,
        workspacePath,
        scannedVersions,
        changedFiles,
        false
      );
      totalLocationless += summary.locationlessCount;
      for (const finding of summary.locationlessFindings) {
        output.appendLine(`Workspace finding [${finding.rule_id}]: ${finding.message}`);
      }
    }

    // Revalidate clean documents that were opened while this scan was in flight
    // (including clean reopens of previously invalidated paths) so Quick Fix
    // and Suppress bind to the active editor revision without manual rescans.
    const hasOpenedUnbound = vscode.workspace.textDocuments.some((document) => {
      if (document.uri.scheme !== "file" || document.isDirty || scannedVersions.has(document)) {
        return false;
      }
      if (changedFiles.has(document.uri.fsPath)) {
        return true;
      }
      const existing = diagnostics.get(document.uri);
      return existing?.some(
        (diagnostic) => diagnosticContext.get(diagnostic)?.revision === undefined
      ) ?? false;
    });
    if (hasOpenedUnbound) {
      rescanPending = true;
    }

    const gapBadge = totalCoverageGaps > 0
      ? ` (${totalCoverageGaps} coverage gap${totalCoverageGaps !== 1 ? "s" : ""})`
      : "";
    const multiRootNote = workspaceFolders.length > 1
      ? ` [${folderNotes.join("; ")}]`
      : "";

    if (totalFindings === 0 && totalCoverageGaps === 0 && errorCount === 0) {
      statusBar.text = `$(check) ${label}`;
      statusBar.tooltip = workspaceFolders.length > 1
        ? `No security findings across ${workspaceFolders.length} folders${multiRootNote}`
        : "No security findings";
      statusBar.color = undefined;
    } else if (totalFindings === 0) {
      statusBar.text = `$(warning) ${label}: 0 findings${gapBadge}`;
      statusBar.tooltip = `0 security findings${gapBadge}${errorCount > 0 ? ` (${errorCount} folder scan error(s))` : ""}${multiRootNote} — click to rescan`;
      statusBar.color = new vscode.ThemeColor("statusBarItem.warningForeground");
    } else {
      const workspaceNote = totalLocationless > 0
        ? ` (${totalLocationless} workspace-level)`
        : "";
      statusBar.text = `$(warning) ${label}: ${totalFindings} finding${totalFindings !== 1 ? "s" : ""}${gapBadge}`;
      statusBar.tooltip = `${totalFindings} security finding${totalFindings !== 1 ? "s" : ""}${workspaceNote}${gapBadge}${multiRootNote} — click to rescan`;
      statusBar.color = new vscode.ThemeColor(
        allPassed
          ? "statusBarItem.warningForeground"
          : "statusBarItem.errorForeground"
      );
    }

    output.appendLine(
      `Scan complete: ${totalFindings} finding(s), ${totalCoverageGaps} coverage gap(s), verdict: ${allPassed ? "PASS" : "FAIL"}`
    );
  } finally {
    activeScanChanges = undefined;
    if (rescanPending) {
      rescanPending = false;
      await scan(diagnostics, output, statusBar);
    }
  }
}

export function deactivate(): void {
  rescanPending = false;
  if (scanTimer) {
    clearTimeout(scanTimer);
  }
}
