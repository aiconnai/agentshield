import { dirname } from "path";
import * as vscode from "vscode";
import { readCliVersion, runScan, runScanDetailed, runFix, runSuppress } from "./scanner";
import { diagnosticContext, updateDiagnostics } from "./diagnostics";
import { AgentShieldCodeActionProvider } from "./codeActions";
import type { ScanResult } from "./types";

let scanTimer: ReturnType<typeof setTimeout> | undefined;
let activeScanChanges: Set<string> | undefined;
let rescanPending = false;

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

        const workspacePath = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath ?? dirname(filePath);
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
        const workspacePath = workspaceFolders[0].uri.fsPath;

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

  const workspacePath = workspaceFolders[0].uri.fsPath;

  statusBar.text = "$(sync~spin) AgentShield...";
  statusBar.tooltip = "Scanning for security issues...";

  try {
    const scanResult: ScanResult = typeof runScanDetailed === "function"
      ? await runScanDetailed(workspacePath, output)
      : await runScan(workspacePath, output).then((report) =>
          report
            ? { kind: "report" as const, report }
            : { kind: "error" as const, message: "Scan failed — check Output panel" }
        );
    const report = scanResult.kind === "report" ? scanResult.report : null;
    const version = report?.tool_version || (await readCliVersion(workspacePath, output));
    const label = version ? `AgentShield ${version}` : "AgentShield";
    if (report?.tool_version) {
      output.appendLine(`AgentShield CLI: ${report.tool_version}`);
    }

    if (scanResult.kind === "no_adapter") {
      statusBar.text = `$(info) ${label}: No target`;
      statusBar.tooltip = "No supported AI agent framework detected in this workspace — click to rescan";
      statusBar.color = undefined;
      diagnostics.clear();
      return;
    }

    if (!report) {
      statusBar.text = `$(error) ${label}`;
      statusBar.tooltip = "Scan failed — previous findings preserved; check Output panel";
      return;
    }

    const summary = updateDiagnostics(report, diagnostics, workspacePath, scannedVersions, changedFiles);
    for (const finding of summary.locationlessFindings) {
      output.appendLine(`Workspace finding [${finding.rule_id}]: ${finding.message}`);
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

    const count = report.verdict.effective_findings;
    if (count === 0) {
      statusBar.text = `$(check) ${label}`;
      statusBar.tooltip = "No security findings";
      statusBar.color = undefined;
    } else {
      const workspaceNote = summary.locationlessCount > 0
        ? ` (${summary.locationlessCount} workspace-level)`
        : "";
      statusBar.text = `$(warning) ${label}: ${count} finding${count !== 1 ? "s" : ""}`;
      statusBar.tooltip = `${count} security finding${count !== 1 ? "s" : ""}${workspaceNote} — click to rescan`;
      statusBar.color = new vscode.ThemeColor(
        report.verdict.pass
          ? "statusBarItem.warningForeground"
          : "statusBarItem.errorForeground"
      );
    }

    output.appendLine(
      `Scan complete: ${count} finding(s), verdict: ${report.verdict.pass ? "PASS" : "FAIL"}`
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
