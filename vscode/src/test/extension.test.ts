import assert from "node:assert/strict";
import test from "node:test";
import type { Diagnostic } from "vscode";
import type { AgentShieldReport } from "../types";

const uri = { scheme: "file", fsPath: "/workspace/requirements.txt" };
const document = { uri, version: 1, isDirty: false };
const statusBar = { text: "", tooltip: "", color: undefined as unknown, show: () => undefined };
const published = new Map<string, Diagnostic[]>();
const commands = new Map<string, (...args: any[]) => Promise<void>>();
const finishScans: Array<(result: AgentShieldReport | import("../types").ScanResult) => void> = [];
const fixCalls: unknown[] = [];
const errors: string[] = [];
const output: string[] = [];
let versionProbeCalls = 0;

type Change = { document: typeof document; contentChanges: unknown[] };
let changeListener: (event: Change) => void;
let openListener: (doc: typeof document) => void;
let saveListener: () => void;
const disposable = { dispose: () => undefined };
const vscodeMock = {
  workspace: {
    workspaceFolders: [{ uri: { fsPath: "/workspace" } }],
    textDocuments: [document],
    getConfiguration: () => ({ get: (key: string, fallback: unknown) => key === "scanOnOpen" ? false : fallback }),
    onDidChangeTextDocument: (listener: typeof changeListener) => {
      changeListener = listener;
      return disposable;
    },
    onDidOpenTextDocument: (listener: typeof openListener) => {
      openListener = listener;
      return disposable;
    },
    onDidSaveTextDocument: (listener: typeof saveListener) => {
      saveListener = listener;
      return disposable;
    },
  },
  commands: {
    registerCommand: (name: string, handler: (...args: any[]) => Promise<void>) => {
      commands.set(name, handler);
      return disposable;
    },
  },
  languages: {
    registerCodeActionsProvider: () => disposable,
    createDiagnosticCollection: () => ({
      clear: () => published.clear(),
      delete: (target: typeof uri) => published.delete(target.fsPath),
      get: (target: typeof uri) => published.get(target.fsPath),
      set: (target: typeof uri, findings: Diagnostic[]) => published.set(target.fsPath, findings),
    }),
  },
  window: {
    createStatusBarItem: () => statusBar,
    createOutputChannel: () => ({ appendLine: (line: string) => output.push(line) }),
    showErrorMessage: (message: string) => errors.push(message),
    showInformationMessage: () => undefined,
  },
  Uri: { file: (fsPath: string) => ({ fsPath, scheme: "file" }), parse: (value: string) => value },
  StatusBarAlignment: { Left: 1 },
  DiagnosticSeverity: { Warning: 1 },
  CodeActionKind: { QuickFix: "quickfix" },
  Diagnostic: class {},
  Range: class {},
  ThemeColor: class {},
};
const scannerMock = {
  runScan: () => new Promise<AgentShieldReport>((resolve) => finishScans.push(resolve as never)),
  runScanDetailed: () => new Promise<import("../types").ScanResult>((resolve) => {
    finishScans.push((value) => {
      if (value && typeof value === "object" && "kind" in value) {
        resolve(value);
      } else {
        resolve({ kind: "report", report: value as AgentShieldReport });
      }
    });
  }),
  resolveFilePath: (file: string) => file,
  runFix: async (_workspace: string, _output: unknown, selection: unknown) => {
    fixCalls.push(selection);
    return { success: true };
  },
  readCliVersion: async () => { versionProbeCalls++; return "1.2.4"; },
};
const Module = require("node:module");
const originalLoad = Module._load;
Module._load = function (request: string, parent: unknown, isMain: boolean) {
  if (request === "vscode") return vscodeMock;
  if (request === "./scanner") return scannerMock;
  return originalLoad.call(this, request, parent, isMain);
};
const { activate, countCoverageGaps } = require("../extension") as typeof import("../extension");
const { diagnosticContext } = require("../diagnostics") as typeof import("../diagnostics");

function scanReport(): AgentShieldReport {
  return {
    tool_version: "1.2.1",
    verdict: { pass: true, total_findings: 1, effective_findings: 1, highest_severity: "medium", fail_threshold: "high" },
    findings: [{
      rule_id: "SHIELD-009", rule_name: "Unpinned Dependency", severity: "medium", confidence: "high",
      attack_category: "supply_chain", message: "Unpinned dependency",
      location: { file: uri.fsPath, line: 2, column: 0, end_line: null, end_column: null },
      evidence: [], taint_path: null, remediation: null, cwe_id: null, fingerprint: "a".repeat(64),
    }],
  };
}

test("keeps activation passive, validates editor revisions, and drains queued scans", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  activate({ subscriptions: [] } as never);
  assert.equal(versionProbeCalls, 0);
  assert.equal(finishScans.length, 0);
  const scan = commands.get("agentshield.scan")!;
  const fix = commands.get("agentshield.fixFinding")!;

  const firstScan = scan();
  finishScans.shift()!(scanReport());
  await firstScan;
  assert.match(statusBar.text, /AgentShield 1\.2\.1/);
  assert.ok(output.includes("AgentShield CLI: 1.2.1"));
  const oldEntry = diagnosticContext.get(published.get(uri.fsPath)![0])!;
  assert.equal(oldEntry.revision?.version, 1);

  const pendingScan = scan();
  document.version++;
  changeListener({ document, contentChanges: [{}] });
  assert.equal(published.has(uri.fsPath), false);
  saveListener();
  t.mock.timers.tick(1500);
  assert.equal(finishScans.length, 1);
  // The saved content can yield the same line and fingerprint for another occurrence.
  finishScans.shift()!(scanReport());
  await Promise.resolve();
  assert.equal(finishScans.length, 1);
  assert.equal(published.has(uri.fsPath), false);
  await fix(uri.fsPath, oldEntry.id);
  assert.deepEqual(fixCalls, []);
  assert.match(errors.at(-1)!, /Rescan and select a current finding/);

  await Promise.all([scan(), scan()]);
  finishScans.shift()!(scanReport());
  await Promise.resolve();
  assert.equal(finishScans.length, 1);
  finishScans.shift()!(scanReport());
  await pendingScan;
  assert.equal(finishScans.length, 0);
  const currentEntry = diagnosticContext.get(published.get(uri.fsPath)![0])!;
  assert.equal(currentEntry.revision?.version, 2);
  assert.notEqual(currentEntry.id, oldEntry.id);
  const applyFix = fix(uri.fsPath, currentEntry.id);
  await Promise.resolve();
  finishScans.shift()!(scanReport());
  await applyFix;
  assert.deepEqual(fixCalls, [{ filePath: uri.fsPath, ruleId: "SHIELD-009", fingerprint: "a".repeat(64), line: 2 }]);

  vscodeMock.workspace.textDocuments.pop();
  const closedScan = scan();
  finishScans.shift()!(scanReport());
  await closedScan;
  const closedEntry = diagnosticContext.get(published.get(uri.fsPath)![0])!;
  assert.equal(closedEntry.revision, undefined);
  document.version++;
  vscodeMock.workspace.textDocuments.push(document);
  await fix(uri.fsPath, closedEntry.id);
  assert.equal(fixCalls.length, 1);
  assert.match(errors.at(-1)!, /Rescan and select a current finding/);

  // Document opened while a scan is already in flight automatically schedules
  // one consolidated revalidation scan without requiring a second open event.
  vscodeMock.workspace.textDocuments.pop();
  const openingAfterScanStart = scan();
  vscodeMock.workspace.textDocuments.push(document);
  finishScans.shift()!(scanReport());
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(finishScans.length, 1);
  const unboundMidFlight = diagnosticContext.get(published.get(uri.fsPath)![0])!;
  assert.equal(unboundMidFlight.revision, undefined);
  finishScans.shift()!(scanReport());
  await openingAfterScanStart;
  assert.equal(finishScans.length, 0);
  const revalidatedMidFlight = diagnosticContext.get(published.get(uri.fsPath)![0])!;
  assert.equal(revalidatedMidFlight.revision?.version, document.version);

  // Dirty file reverted, closed, and reopened clean while a scan is in flight
  // also triggers one consolidated revalidation scan even though diagnostics
  // for the invalidated path were skipped in the initial pass.
  document.isDirty = true;
  const dirtyReopenScan = scan();
  vscodeMock.workspace.textDocuments.pop();
  const reopenedCleanDoc = { ...document, isDirty: false, version: document.version + 1 };
  vscodeMock.workspace.textDocuments.push(reopenedCleanDoc);
  finishScans.shift()!(scanReport());
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(finishScans.length, 1);
  finishScans.shift()!(scanReport());
  await dirtyReopenScan;
  assert.equal(finishScans.length, 0);
  const reboundClean = diagnosticContext.get(published.get(uri.fsPath)![0])!;
  assert.equal(reboundClean.revision?.version, reopenedCleanDoc.version);
  // Restore original document reference for subsequent assertions
  document.isDirty = false;
  document.version = reopenedCleanDoc.version;
  vscodeMock.workspace.textDocuments.pop();
  vscodeMock.workspace.textDocuments.push(document);

  // Opening a document AFTER a scan completed with unbound diagnostics triggers revalidation.
  vscodeMock.workspace.textDocuments.pop();
  const closedThenOpenScan = scan();
  finishScans.shift()!(scanReport());
  await closedThenOpenScan;
  assert.equal(diagnosticContext.get(published.get(uri.fsPath)![0])!.revision, undefined);
  vscodeMock.workspace.textDocuments.push(document);
  openListener(document);
  assert.equal(finishScans.length, 1);
  finishScans.shift()!(scanReport());
  await Promise.resolve();
  await Promise.resolve();
  const revalidated = diagnosticContext.get(published.get(uri.fsPath)![0])!;
  assert.equal(revalidated.revision?.version, document.version);

  // no_adapter renders an informational status without $(error)
  const noAdapterScan = scan();
  finishScans.shift()!({ kind: "no_adapter", message: "No suitable adapter found" });
  await noAdapterScan;
  assert.match(statusBar.text, /\$\(info\)/);
  assert.doesNotMatch(statusBar.text, /\$\(error\)/);
  assert.equal(published.size, 0);

  // Transient scan/parse errors preserve prior diagnostics instead of clearing them
  const seededScan = scan();
  finishScans.shift()!(scanReport());
  await seededScan;
  assert.equal(published.get(uri.fsPath)?.length, 1);
  const failedScan = scan();
  finishScans.shift()!({ kind: "error", message: "Failed to parse scanner JSON" });
  await failedScan;
  assert.match(statusBar.text, /\$\(error\)/);
  assert.equal(published.get(uri.fsPath)?.length, 1, "prior diagnostics must be preserved on scan error");

  // Locationless findings (e.g. SHIELD-008) reconcile with status bar count
  const loclessReport: AgentShieldReport = {
    tool_version: "1.2.4",
    verdict: { pass: false, total_findings: 2, effective_findings: 2, highest_severity: "high", fail_threshold: "high" },
    findings: [
      ...scanReport().findings,
      {
        rule_id: "SHIELD-008", rule_name: "Excessive Permissions", severity: "high", confidence: "high",
        attack_category: "excessive_permissions", message: "Wildcard tool scope",
        location: null, evidence: [], taint_path: null, remediation: null, cwe_id: null, fingerprint: "b".repeat(64),
      },
    ],
  };
  const loclessScan = scan();
  finishScans.shift()!(loclessReport);
  await loclessScan;
  assert.match(statusBar.text, /2 findings/);
  assert.equal(published.get("/workspace")?.length, 1);
  assert.equal(published.get(uri.fsPath)?.length, 1);

  // Multi-root workspaces scan every folder and surface non-pruned coverage gaps clearly
  const secondUri = { scheme: "file", fsPath: "/workspace-b/server.py" };
  const originalFolders = vscodeMock.workspace.workspaceFolders;
  vscodeMock.workspace.workspaceFolders = [
    { uri: { fsPath: "/workspace" }, name: "root-a" } as never,
    { uri: { fsPath: "/workspace-b" }, name: "root-b" } as never,
  ];
  try {
    const multiScan = scan();
    assert.equal(finishScans.length, 1);
    finishScans.shift()!({
      tool_version: "1.3.2",
      verdict: { pass: true, total_findings: 0, effective_findings: 0, highest_severity: null, fail_threshold: "high" },
      findings: [],
      coverage: {
        skipped_total: 2,
        skipped: [
          { path: "node_modules", reason: "pruned" },
          { path: "big.py", reason: "truncated" },
        ],
      },
    });
    await Promise.resolve();
    assert.equal(finishScans.length, 1);
    finishScans.shift()!({
      tool_version: "1.3.2",
      verdict: { pass: false, total_findings: 1, effective_findings: 1, highest_severity: "high", fail_threshold: "high" },
      findings: [{
        rule_id: "SHIELD-001", rule_name: "Command Injection", severity: "high", confidence: "high",
        attack_category: "command_injection", message: "cmd inject",
        location: { file: secondUri.fsPath, line: 5, column: 0, end_line: null, end_column: null },
        evidence: [], taint_path: null, remediation: null, cwe_id: "CWE-78", fingerprint: "c".repeat(64),
      }],
      coverage: {
        skipped_total: 1,
        skipped: [{ path: "generated.bin", reason: "parser_unsupported" }],
      },
    });
    await multiScan;

    assert.match(statusBar.text, /1 finding \(2 coverage gaps\)/);
    assert.match(statusBar.tooltip, /root-a: 0 finding\(s\), 1 gap\(s\)/);
    assert.match(statusBar.tooltip, /root-b: 1 finding\(s\), 1 gap\(s\)/);
    assert.equal(published.get(secondUri.fsPath)?.length, 1);
    assert.ok(output.some((line) => line.includes("Coverage gaps in root-a: 1 path(s)")));
    assert.ok(output.some((line) => line.includes("Coverage gaps in root-b: 1 path(s)")));

    // Deliberately pruned directories alone do not count as coverage gaps.
    assert.equal(
      countCoverageGaps({ skipped_total: 1, skipped: [{ path: ".venv", reason: "pruned" }] }),
      0
    );
    assert.equal(
      countCoverageGaps({ skipped_total: 5, skipped: [{ path: ".venv", reason: "pruned" }] }),
      4
    );
  } finally {
    vscodeMock.workspace.workspaceFolders = originalFolders;
  }
});
