import assert from "node:assert/strict";
import test from "node:test";

const Module = require("node:module");
const originalLoad = Module._load;
let binaryPath = "";
let workspaceSettings: Record<string, unknown> = {};
const vscodeMock = {
  workspace: {
    getConfiguration: () => ({
      get: (key: string, fallback: unknown) =>
        key === "binaryPath" ? binaryPath : workspaceSettings[key] ?? fallback,
    }),
  },
  window: { showWarningMessage: () => undefined },
};
Module._load = function (request: string, parent: unknown, isMain: boolean) {
  if (request === "vscode") {
    return vscodeMock;
  }
  return originalLoad.call(this, request, parent, isMain);
};

const { buildScanArgs, parseReport, readCliVersion, resolveBinary, runFix, runScan } = require("../scanner") as typeof import("../scanner");

const outputLines: string[] = [];
const output = { appendLine: (line: string) => outputLines.push(line) };

test("builds scanner command inputs from configuration", () => {
  assert.equal(resolveBinary("/opt/agentshield"), "/opt/agentshield");
  assert.equal(resolveBinary(""), "agentshield");
  assert.deepEqual(buildScanArgs("/workspace", true), [
    "scan",
    "/workspace",
    "--format",
    "json",
    "--ignore-tests",
  ]);
  assert.deepEqual(buildScanArgs("/workspace", false), [
    "scan",
    "/workspace",
    "--format",
    "json",
  ]);
});

test("parses reports and honors scanner exit codes", async () => {
  const report = { findings: [], summary: {}, tool_version: "1.2.0" };
  const reportJson = JSON.stringify(report);
  assert.deepEqual(parseReport(reportJson, output as never), report);
  assert.equal(parseReport("not-json", output as never), null);

  const findingsExecutor = async () => {
    const error = Object.assign(new Error("findings"), {
      code: 1,
      stdout: reportJson,
      stderr: "",
    });
    throw error;
  };
  assert.deepEqual(
    await runScan("/workspace", output as never, findingsExecutor),
    report
  );

  const failureExecutor = async () => {
    throw Object.assign(new Error("scan failed"), {
      code: 2,
      stdout: "",
      stderr: "bad configuration",
    });
  };
  assert.equal(
    await runScan("/workspace", output as never, failureExecutor),
    null
  );
  assert.ok(outputLines.some((line) => line.includes("bad configuration")));
});

test("reports executable version for PATH and for a configured binary", async () => {
  const calls: string[][] = [];
  const execute = async (binary: string, args: string[]) => {
    calls.push([binary, ...args]);
    return { stdout: `agentshield ${binary === "agentshield" ? "1.2.0" : "1.3.0-rc.1"}\n`, stderr: "" };
  };
  assert.equal(await readCliVersion("/workspace", output as never, execute), "1.2.0");
  binaryPath = "/opt/bin/agentshield";
  try {
    assert.equal(await readCliVersion("/workspace", output as never, execute), "1.3.0-rc.1");
  } finally {
    binaryPath = "";
  }
  assert.deepEqual(calls, [["agentshield", "--version"], ["/opt/bin/agentshield", "--version"]]);
  assert.ok(outputLines.includes("AgentShield CLI (agentshield): 1.2.0"));
  assert.ok(outputLines.includes("AgentShield CLI (/opt/bin/agentshield): 1.3.0-rc.1"));
});

const selection = {
  filePath: "/workspace/src/requirements.txt",
  ruleId: "SHIELD-009",
  fingerprint: "a".repeat(64),
  line: 2,
};

test("launches a scoped CLI fix with the workspace root and fingerprint", async () => {
  const calls: string[][] = [];
  const execute = async (binary: string, args: string[], options: { cwd: string }) => {
    assert.equal(binary, "agentshield");
    assert.equal(options.cwd, "/workspace");
    calls.push(args);
    return { stdout: "", stderr: "" };
  };
  assert.deepEqual(await runFix("/workspace", output as never, selection, execute), { success: true });
  assert.deepEqual(await runFix("/workspace", output as never, undefined, execute), { success: true });
  assert.deepEqual(calls, [
    ["fix", selection.filePath, "--rules", selection.ruleId, "--fingerprint", selection.fingerprint, "--line", "2", "--scan-root", "/workspace", "--ignore-tests"],
    ["fix", "/workspace"],
  ]);
});

test("uses the same workspace policy inputs for scans and scoped fixes with spaced paths", async () => {
  const workspace = "/workspace root";
  const filePath = `${workspace}/app folder/requirements.txt`;
  const configPath = "settings folder/Scan Policy.toml";
  const rulesDir = "settings folder/Custom Rules";
  const baselinePath = "settings folder/Baseline.json";
  const calls: string[][] = [];
  const execute = async (_binary: string, args: string[], options: { cwd: string }) => {
    assert.equal(options.cwd, workspace);
    calls.push(args);
    return { stdout: '{"findings":[]}', stderr: "" };
  };
  workspaceSettings = {
    configPath: ` ${configPath} `,
    rulesDir: ` ${rulesDir} `,
    ignoreTests: false,
    baselinePath: ` ${baselinePath} `,
    failOn: "medium",
  };
  try {
    await runScan(workspace, output as never, execute);
    await runFix(workspace, output as never, { ...selection, filePath }, execute);
    await runFix(workspace, output as never, undefined, execute);
  } finally {
    workspaceSettings = {};
  }
  assert.deepEqual(calls, [
    ["scan", workspace, "--format", "json", "--config", configPath, "--baseline", baselinePath, "--fail-on", "medium", "--rules-dir", rulesDir],
    ["fix", filePath, "--rules", selection.ruleId, "--fingerprint", selection.fingerprint, "--line", "2", "--scan-root", workspace, "--config", configPath, "--rules-dir", rulesDir, "--baseline", baselinePath],
    ["fix", workspace],
  ]);
});

test("shows the scoped CLI failure and never retries without the fingerprint", async () => {
  const scenarios = [
    ["error: unexpected argument '--fingerprint' found\n", /requires a newer AgentShield CLI/],
    ["error: unexpected argument '--config' found\n", /requires a newer AgentShield CLI/],
    ["error: unexpected argument '--baseline' found\n", /requires a newer AgentShield CLI/],
    ["Error: Configuration error: Finding is no longer present at the selected location. Rescan and select a current finding.\n", /Rescan and select a current finding/],
    ["Error: Rule error (SHIELD-009): No supported autofix for the selected finding.\n", /No supported autofix/],
  ] as const;
  for (const [stderr, message] of scenarios) {
    let calls = 0;
    const execute = async (_binary: string, args: string[]) => {
      calls++;
      assert.ok(args.includes(selection.fingerprint));
      throw Object.assign(new Error("CLI failed"), { code: 2, stderr });
    };
    const result = await runFix("/workspace", output as never, selection, execute);
    assert.ok(!result.success);
    assert.match(result.message, message);
    assert.equal(calls, 1);
  }
  const incomplete = await runFix("/workspace", output as never, { ...selection, fingerprint: "" }, async () => {
    throw new Error("The CLI must receive a fingerprint for a selected finding");
  });
  assert.ok(!incomplete.success);
  assert.match(incomplete.message, /Rescan/);
});
