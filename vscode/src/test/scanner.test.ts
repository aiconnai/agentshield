import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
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

const {
  buildScanArgs,
  clearCliVersionCache,
  parseReport,
  readCliVersion,
  resolveBinary,
  runFix,
  runScan,
  runScanDetailed,
  runSuppress,
} = require("../scanner") as typeof import("../scanner");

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

test("reports executable version for PATH and for a configured binary and caches per binary", async () => {
  clearCliVersionCache();
  const calls: string[][] = [];
  const execute = async (binary: string, args: string[]) => {
    calls.push([binary, ...args]);
    return { stdout: `agentshield ${binary === "agentshield" ? "1.2.0" : "1.3.0-rc.1"}\n`, stderr: "" };
  };
  assert.equal(await readCliVersion("/workspace", output as never, execute), "1.2.0");
  // Second call for the same binary hits the cache without spawning the CLI.
  assert.equal(await readCliVersion("/workspace", output as never, execute), "1.2.0");
  binaryPath = "/opt/bin/agentshield";
  try {
    assert.equal(await readCliVersion("/workspace", output as never, execute), "1.3.0-rc.1");
    assert.equal(await readCliVersion("/workspace", output as never, execute), "1.3.0-rc.1");
  } finally {
    binaryPath = "";
    clearCliVersionCache();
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
    ["fix", "/workspace", "--ignore-tests"],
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
    ["fix", workspace, "--config", configPath, "--rules-dir", rulesDir, "--baseline", baselinePath],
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

test("runScanDetailed uses --status-file to distinguish no_adapter from scan_error", async () => {
  const fs = require("node:fs") as typeof import("node:fs");
  const noAdapterExec = async (_binary: string, args: string[]) => {
    const idx = args.indexOf("--status-file");
    assert.ok(idx !== -1, "expected --status-file in args");
    fs.writeFileSync(
      args[idx + 1],
      JSON.stringify({
        schema_version: "scan-status-v1",
        outcome: "no_adapter",
        exit_code: 2,
        finding_count: 0,
      })
    );
    throw Object.assign(new Error("no adapter"), {
      code: 2,
      stdout: "",
      stderr: "Error: No suitable adapter found",
    });
  };
  const noAdapter = await runScanDetailed("/workspace", output as never, noAdapterExec);
  assert.equal(noAdapter.kind, "no_adapter");

  const scanErrorExec = async (_binary: string, args: string[]) => {
    const idx = args.indexOf("--status-file");
    fs.writeFileSync(
      args[idx + 1],
      JSON.stringify({
        schema_version: "scan-status-v1",
        outcome: "scan_error",
        exit_code: 2,
        finding_count: 0,
      })
    );
    throw Object.assign(new Error("bad config"), {
      code: 2,
      stdout: "",
      stderr: "Error: invalid config",
    });
  };
  const scanError = await runScanDetailed("/workspace", output as never, scanErrorExec);
  assert.equal(scanError.kind, "error");
});

test("runSuppress honors agentshield.configPath", async () => {
  const calls: string[][] = [];
  const execute = async (_binary: string, args: string[]) => {
    calls.push(args);
    return { stdout: "", stderr: "" };
  };
  workspaceSettings = { configPath: " custom/policy.toml ", rulesDir: " custom/rules " };
  try {
    const ok = await runSuppress("/workspace", output as never, "a".repeat(64), "accepted", execute);
    assert.equal(ok.success, true);
  } finally {
    workspaceSettings = {};
  }
  assert.deepEqual(calls, [
    ["suppress", "a".repeat(64), "--reason", "accepted", "--scan-root", "/workspace", "--ignore-tests", "--rules-dir", "custom/rules", "--config", "custom/policy.toml"],
  ]);
});

test("reports temporary directory failure before spawning the scanner", async (t) => {
  t.mock.method(require("node:fs"), "mkdtempSync", () => {
    throw Object.assign(new Error("read-only directory"), { code: "ENOENT" });
  });
  let ran = false;
  const result = await runScanDetailed("/workspace", output as never, async () => {
    ran = true;
    return { stdout: "", stderr: "" };
  });
  assert.equal(ran, false);
  assert.equal(result.kind, "error");
  if (result.kind === "error") assert.match(result.message, /read-only directory/);
});

test("does not retry a workspace fix without policy flags on older CLIs", async () => {
  let attempts = 0;
  const result = await runFix("/workspace", output as never, undefined, async () => {
    attempts++;
    throw Object.assign(new Error("CLI failed"), { code: 2, stderr: "unexpected argument '--ignore-tests'" });
  });
  assert.equal(attempts, 1);
  assert.ok(!result.success);
  assert.match(result.message, /newer AgentShield CLI/);
});

test("reports unsupported v1.2.4 policy flags without retrying mutations", async () => {
  let attempts = 0;
  const execute = async (_binary: string, args: string[]) => {
    attempts++;
    const stderr = args[0] === "fix"
      ? "error: the following required arguments were not provided:\n  --fingerprint <SHA256>"
      : "error: unexpected argument '--scan-root' found";
    throw Object.assign(new Error("CLI failed"), { code: 2, stderr });
  };
  const fix = await runFix("/workspace", output as never, undefined, execute);
  const suppress = await runSuppress("/workspace", output as never, "a".repeat(64), "accepted", execute);
  for (const result of [fix, suppress]) {
    assert.ok(!result.success);
    assert.match(result.message, /newer AgentShield CLI/);
  }
  assert.equal(attempts, 2);
});

test("restricts agentshield.binaryPath setting to machine scope in package.json", () => {
  const pkgPath = path.resolve(__dirname, "../../package.json");
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  assert.equal(
    pkg.contributes?.configuration?.properties?.["agentshield.binaryPath"]?.scope,
    "machine",
    "agentshield.binaryPath must be machine-scoped so workspace settings cannot override the executable",
  );
});
