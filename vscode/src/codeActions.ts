import * as vscode from "vscode";
import { diagnosticContext } from "./diagnostics";

export const FIXABLE_RULES = new Set(["SHIELD-016", "SHIELD-009"]);

export class AgentShieldCodeActionProvider implements vscode.CodeActionProvider {
  public static readonly providedCodeActionKinds = [
    vscode.CodeActionKind.QuickFix,
  ];

  provideCodeActions(
    document: vscode.TextDocument,
    _range: vscode.Range | vscode.Selection,
    context: vscode.CodeActionContext,
    _token: vscode.CancellationToken
  ): vscode.CodeAction[] {
    const config = vscode.workspace.getConfiguration("agentshield");
    if (!config.get<boolean>("enableQuickFix", true) || document.isDirty) {
      return [];
    }

    const actions: vscode.CodeAction[] = [];

    for (const diagnostic of context.diagnostics) {
      if (diagnostic.source !== "AgentShield") {
        continue;
      }

      const ruleId =
        typeof diagnostic.code === "object" && diagnostic.code !== null
          ? String(diagnostic.code.value)
          : String(diagnostic.code || "");

      const entry = diagnosticContext.get(diagnostic);
      if (
        !entry?.revision
        || entry.revision.document !== document
        || entry.revision.version !== document.version
      ) {
        continue;
      }
      const { finding } = entry;

      // 1. Auto-fix action for fixable rules
      const isFixable = finding.autofixable ?? FIXABLE_RULES.has(ruleId);
      const npm = ruleId === "SHIELD-009" && /(?:^|[\\/])package\.json$/.test(document.uri.fsPath);
      const line = finding.location?.line ?? 0;
      // The CLI edits only standalone dependency entries, never inline objects.
      const editable = !npm || (line > 0 && line <= document.lineCount
        && /^\s*"[^"]+"\s*:\s*"(?:[~^]|>=)[a-zA-Z0-9_.-]+"\s*,?\s*$/.test(document.lineAt(line - 1).text));
      if (isFixable && editable && finding.fingerprint && finding.location) {
        const fixAction = new vscode.CodeAction(
          `Fix with AgentShield: ${ruleId}`,
          vscode.CodeActionKind.QuickFix
        );
        fixAction.command = {
          command: "agentshield.fixFinding",
          title: "Fix with AgentShield",
          arguments: [document.uri.fsPath, entry.id],
        };
        fixAction.diagnostics = [diagnostic];
        fixAction.isPreferred = true;
        actions.push(fixAction);
      }

      // 2. Suppress finding in .agentshield.toml
      if (finding.fingerprint) {
        const suppressAction = new vscode.CodeAction(
          `Suppress ${ruleId} (${finding.fingerprint.slice(0, 8)}) in .agentshield.toml`,
          vscode.CodeActionKind.QuickFix
        );
        suppressAction.command = {
          command: "agentshield.suppressFinding",
          title: "Suppress finding",
          arguments: [finding.fingerprint, ruleId],
        };
        suppressAction.diagnostics = [diagnostic];
        actions.push(suppressAction);
      }
    }

    return actions;
  }
}
