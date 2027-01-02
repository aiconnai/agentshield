import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import test from "node:test";

class Position {
  constructor(public line: number, public character: number) {}
}
class Range {
  public readonly start: Position;
  public readonly end: Position;
  constructor(
    public startLine: number,
    public startColumn: number,
    public endLine: number,
    public endColumn: number
  ) {
    this.start = new Position(startLine, startColumn);
    this.end = new Position(endLine, endColumn);
  }
}
class Diagnostic {
  source?: string;
  code?: unknown;
  relatedInformation?: unknown[];
  constructor(
    public range: Range,
    public message: string,
    public severity: number
  ) {}
}
class Location {
  constructor(public uri: unknown, public range: Position) {}
}
class DiagnosticRelatedInformation {
  constructor(public location: Location, public message: string) {}
}

const vscodeMock = {
  DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2 },
  Position,
  Range,
  Diagnostic,
  Location,
  DiagnosticRelatedInformation,
  Uri: {
    file: (fsPath: string) => ({ fsPath, scheme: "file" }),
    parse: (value: string) => ({ value }),
  },
  workspace: {
    getConfiguration: () => ({ get: <T>(_key: string, fallback: T) => fallback }),
  },
};

const Module = require("node:module");
const originalLoad = Module._load;
Module._load = function (request: string, parent: unknown, isMain: boolean) {
  if (request === "vscode") return vscodeMock;
  return originalLoad.call(this, request, parent, isMain);
};

const { parseReport } = require("../scanner") as typeof import("../scanner");
const { findingToDiagnostic } = require("../diagnostics") as typeof import("../diagnostics");
Module._load = originalLoad;

test("VS Code parses shared report_contract_vectors.json and maps diagnostics accurately", () => {
  const corpusPath = path.resolve(
    __dirname,
    "..",
    "..",
    "..",
    "tests",
    "fixtures",
    "conformance",
    "report_contract_vectors.json"
  );
  const corpus = JSON.parse(fs.readFileSync(corpusPath, "utf8"));
  const outputLines: string[] = [];
  const output = { appendLine: (line: string) => outputLines.push(line) };

  const parsed = parseReport(JSON.stringify(corpus.canonical_report), output as never);
  assert.ok(parsed, "canonical conformance report must parse");
  assert.equal(parsed.tool_version, "1.3.2");
  assert.equal(parsed.verdict.pass, false);
  assert.equal(parsed.findings.length, 4);

  const [cmdInject, npmExact, npmPartial, locless] = parsed.findings;
  assert.equal(cmdInject.autofixable, false);
  assert.equal(npmExact.autofixable, true);
  assert.equal(npmPartial.autofixable, false);
  assert.equal(locless.location, null);

  const d0 = findingToDiagnostic(cmdInject);
  assert.equal(d0.severity, vscodeMock.DiagnosticSeverity.Error);
  assert.equal(d0.range.start.line, 11);

  const d1 = findingToDiagnostic(npmExact);
  assert.equal(d1.severity, vscodeMock.DiagnosticSeverity.Warning);

  const d3 = findingToDiagnostic(locless);
  assert.equal(d3.range.start.line, 0);
  assert.equal(d3.severity, vscodeMock.DiagnosticSeverity.Warning);
  assert.equal(outputLines.length, 0);
});

test("vscode/src/types.ts stays in parity with canonical scan-report and scan-status JSON Schemas", () => {
  const repoRoot = path.resolve(__dirname, "..", "..", "..");
  const reportSchema = JSON.parse(
    fs.readFileSync(path.join(repoRoot, "schemas", "scan-report.schema.json"), "utf8")
  );
  const statusSchema = JSON.parse(
    fs.readFileSync(path.join(repoRoot, "schemas", "scan-status-v1.schema.json"), "utf8")
  );
  const typesSource = fs.readFileSync(
    path.join(repoRoot, "vscode", "src", "types.ts"),
    "utf8"
  );

  // Every required top-level property of ScanReport must exist on AgentShieldReport
  const reportBlock = /export interface AgentShieldReport\s*\{([\s\S]*?)\}/.exec(typesSource)?.[1];
  assert.ok(reportBlock, "AgentShieldReport interface must exist in vscode/src/types.ts");
  for (const field of reportSchema.required as string[]) {
    assert.match(
      reportBlock,
      new RegExp(`\\b${field}\\??\\s*:`),
      `AgentShieldReport is missing canonical schema property '${field}'`
    );
  }

  // Every required Finding property must exist on Finding
  const findingBlock = /export interface Finding\s*\{([\s\S]*?)\}/.exec(typesSource)?.[1];
  assert.ok(findingBlock, "Finding interface must exist in vscode/src/types.ts");
  for (const field of reportSchema.$defs.Finding.required as string[]) {
    assert.match(
      findingBlock,
      new RegExp(`\\b${field}\\??\\s*:`),
      `Finding is missing canonical schema property '${field}'`
    );
  }

  // Every Severity and AttackCategory enum value must exist in types.ts
  const severityBlock = /export type Severity\s*=([\s\S]*?);/.exec(typesSource)?.[1];
  assert.ok(severityBlock, "Severity union must exist in vscode/src/types.ts");
  for (const sev of reportSchema.$defs.Severity.enum as string[]) {
    assert.ok(
      severityBlock.includes(`"${sev}"`),
      `Severity union is missing canonical value '${sev}'`
    );
  }

  const categoryBlock = /export type AttackCategory\s*=([\s\S]*?);/.exec(typesSource)?.[1];
  assert.ok(categoryBlock, "AttackCategory union must exist in vscode/src/types.ts");
  for (const cat of reportSchema.$defs.AttackCategory.enum as string[]) {
    assert.ok(
      categoryBlock.includes(`"${cat}"`),
      `AttackCategory union is missing canonical value '${cat}'`
    );
  }

  // Every ScanStatus required field and outcome enum value must exist in types.ts
  const statusBlock = /export interface ScanStatus\s*\{([\s\S]*?)\}/.exec(typesSource)?.[1];
  assert.ok(statusBlock, "ScanStatus interface must exist in vscode/src/types.ts");
  for (const field of statusSchema.required as string[]) {
    assert.match(
      statusBlock,
      new RegExp(`\\b${field}\\??\\s*:`),
      `ScanStatus is missing canonical schema property '${field}'`
    );
  }
  for (const outcome of statusSchema.properties.outcome.enum as string[]) {
    assert.ok(
      statusBlock.includes(`"${outcome}"`),
      `ScanStatus.outcome is missing canonical value '${outcome}'`
    );
  }
});
