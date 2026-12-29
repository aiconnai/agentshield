import assert from "node:assert/strict";
import test from "node:test";

const Module = require("node:module");
const originalLoad = Module._load;
const vscodeMock = {
  workspace: {
    getConfiguration: () => ({
      get: (key: string, fallback: unknown) =>
        key === "enableQuickFix" ? true : fallback,
    }),
  },
  window: {
    showInformationMessage: () => undefined,
    showErrorMessage: () => undefined,
    showInputBox: () => undefined,
  },
  CodeActionKind: {
    QuickFix: "quickfix",
  },
  CodeAction: class {
    title: string;
    kind: unknown;
    command?: unknown;
    diagnostics?: unknown[];
    isPreferred?: boolean;
    constructor(title: string, kind: unknown) {
      this.title = title;
      this.kind = kind;
    }
  },
  Range: class {
    start: unknown;
    end: unknown;
    constructor(sl: number, sc: number, el: number, ec: number) {
      this.start = { line: sl, character: sc };
      this.end = { line: el, character: ec };
    }
  },
  DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2 },
  Diagnostic: class {
    range: unknown;
    message: string;
    severity: number;
    source?: string;
    code?: unknown;
    constructor(range: unknown, message: string, severity: number) {
      this.range = range;
      this.message = message;
      this.severity = severity;
    }
  },
  Uri: {
    file: (f: string) => ({ fsPath: f }),
    parse: (u: string) => ({ uri: u }),
  },
};

Module._load = function (request: string, parent: unknown, isMain: boolean) {
  if (request === "vscode") {
    return vscodeMock;
  }
  return originalLoad.call(this, request, parent, isMain);
};

const { AgentShieldCodeActionProvider, FIXABLE_RULES } = require("../codeActions") as typeof import("../codeActions");
const { diagnosticContext } = require("../diagnostics") as typeof import("../diagnostics");
const { buildScanArgs } = require("../scanner") as typeof import("../scanner");

test("FIXABLE_RULES contains SHIELD-016 and SHIELD-009", () => {
  assert.ok(FIXABLE_RULES.has("SHIELD-016"));
  assert.ok(FIXABLE_RULES.has("SHIELD-009"));
  assert.ok(!FIXABLE_RULES.has("SHIELD-001"));
});

test("buildScanArgs includes --rules-dir when provided", () => {
  const args = buildScanArgs(
    "/workspace",
    true,
    ".agentshield.toml",
    "baseline.json",
    "high",
    "/custom/rules"
  );
  assert.deepEqual(args, [
    "scan",
    "/workspace",
    "--format",
    "json",
    "--ignore-tests",
    "--config",
    ".agentshield.toml",
    "--baseline",
    "baseline.json",
    "--fail-on",
    "high",
    "--rules-dir",
    "/custom/rules",
  ]);
});

test("Quick Fix carries the identity of each diagnostic in the current revision", () => {
  const provider = new AgentShieldCodeActionProvider();
  const mockDoc = { uri: { fsPath: "/workspace/server.py" }, version: 1, isDirty: false };
  const fingerprints = ["a".repeat(64), "b".repeat(64)];
  const diagnostics = fingerprints.map((fingerprint, index) => {
    const diagnostic = new vscodeMock.Diagnostic(
      new vscodeMock.Range(index, 0, index, 30),
      "Unsafe deserialization detected",
      vscodeMock.DiagnosticSeverity.Error
    );
    diagnostic.source = "AgentShield";
    diagnostic.code = { value: "SHIELD-016" };
    diagnosticContext.set(diagnostic as never, {
      id: index,
      finding: { fingerprint, location: { line: index + 1 } } as never,
      revision: { document: mockDoc as never, version: 1 },
    });
    return diagnostic;
  });
  const actions = provider.provideCodeActions(
    mockDoc as never,
    new vscodeMock.Range(1, 0, 1, 30) as never,
    { diagnostics } as never,
    {} as never
  );

  const fixes = actions.filter((action) => action.command?.command === "agentshield.fixFinding");
  assert.equal(fixes.length, 2);
  for (const [index, fix] of fixes.entries()) {
    assert.equal(fix.kind, "quickfix");
    assert.deepEqual(fix.diagnostics, [diagnostics[index]]);
    assert.deepEqual(fix.command?.arguments, [mockDoc.uri.fsPath, index]);
    assert.equal(diagnosticContext.get(diagnostics[index] as never)?.finding.fingerprint, fingerprints[index]);
  }

  mockDoc.version++;
  assert.deepEqual(provider.provideCodeActions(
    mockDoc as never,
    new vscodeMock.Range(1, 0, 1, 30) as never,
    { diagnostics } as never,
    {} as never
  ), []);
});

test("Quick Fix requires a diagnostic with a fingerprint", () => {
  const provider = new AgentShieldCodeActionProvider();
  const document = { uri: { fsPath: "/workspace/requirements.txt" }, version: 1, isDirty: false };
  const range = new vscodeMock.Range(1, 0, 1, 30);
  const diagnostic = new vscodeMock.Diagnostic(range, "Dependency is unpinned", vscodeMock.DiagnosticSeverity.Warning);
  diagnostic.source = "AgentShield";
  diagnostic.code = { value: "SHIELD-009" };
  diagnosticContext.set(diagnostic as never, {
    id: 1,
    finding: { fingerprint: null, location: { line: 2 } } as never,
    revision: { document: document as never, version: 1 },
  });
  const actions = provider.provideCodeActions(
    document as never,
    range as never,
    { diagnostics: [diagnostic] } as never,
    {} as never
  );
  assert.deepEqual(actions, []);
});

test("opening a file cannot bind a diagnostic that lacks a scanned editor revision", () => {
  const provider = new AgentShieldCodeActionProvider();
  const document = { uri: { fsPath: "/workspace/requirements.txt" }, version: 1, isDirty: false };
  const range = new vscodeMock.Range(1, 0, 1, 30);
  const diagnostic = new vscodeMock.Diagnostic(range, "Dependency is unpinned", vscodeMock.DiagnosticSeverity.Warning);
  diagnostic.source = "AgentShield";
  diagnostic.code = { value: "SHIELD-009" };
  diagnosticContext.set(diagnostic as never, {
    id: 1,
    finding: { fingerprint: "a".repeat(64), location: { line: 2 } } as never,
  });
  const actions = provider.provideCodeActions(
    document as never,
    range as never,
    { diagnostics: [diagnostic] } as never,
    {} as never
  );
  assert.deepEqual(actions, []);
  assert.equal(diagnosticContext.get(diagnostic as never)?.revision, undefined);
});

test("compact npm entries keep suppression without an unusable Quick Fix", () => {
  const provider = new AgentShieldCodeActionProvider();
  const range = new vscodeMock.Range(0, 0, 0, 20);
  for (const [text, count] of [
    ['{"dependencies":{"pkg":"^1"}}', 1],
    ['"pkg":"^1", "other":"^2"', 1],
    ['  "pkg": "^1",', 2],
  ] as const) {
    const document = { uri: { fsPath: "/workspace/package.json" }, version: 1, lineCount: 1, lineAt: () => ({ text }) };
    const diagnostic = new vscodeMock.Diagnostic(range, "Unpinned", vscodeMock.DiagnosticSeverity.Warning);
    diagnostic.source = "AgentShield";
    diagnostic.code = { value: "SHIELD-009" };
    diagnosticContext.set(diagnostic as never, {
      id: 1,
      finding: { autofixable: true, fingerprint: "a".repeat(64), location: { line: 1 } } as never,
      revision: { document: document as never, version: 1 },
    });
    const actions = provider.provideCodeActions(document as never, range as never, { diagnostics: [diagnostic] } as never, {} as never);
    assert.equal(actions.length, count);
    assert.ok(actions.some(action => action.command?.command === "agentshield.suppressFinding"));
  }
});
