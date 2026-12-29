import { execFile } from "child_process";
import * as fs from "fs";
import * as os from "os";
import { promisify } from "util";
import * as path from "path";
import * as vscode from "vscode";
import { AgentShieldReport, ScanResult, ScanStatus } from "./types";

const execFileAsync = promisify(execFile);
const cliVersionCache = new Map<string, string>();

export function clearCliVersionCache(): void {
  cliVersionCache.clear();
}

export function cacheCliVersion(binary: string, version: string): void {
  if (version) {
    cliVersionCache.set(binary, version);
  }
}

type ScanExecutor = (
  binary: string,
  args: string[],
  options: { timeout: number; maxBuffer: number; cwd: string }
) => Promise<{ stdout: string; stderr: string }>;

/**
 * Locate the agentshield binary.
 *
 * Priority: user setting > PATH lookup.
 */
export function findBinary(): string {
  const config = vscode.workspace.getConfiguration("agentshield");
  const configured = config.get<string>("binaryPath", "");
  return resolveBinary(configured);
}

export function resolveBinary(configured: string): string {
  return configured || "agentshield";
}

/** Report the version of the same executable that the extension uses to scan. */
export async function readCliVersion(
  workspacePath: string,
  output: vscode.OutputChannel,
  execute: ScanExecutor = execFileAsync
): Promise<string | undefined> {
  const binary = findBinary();
  const cached = cliVersionCache.get(binary);
  if (cached) {
    return cached;
  }
  try {
    const { stdout } = await execute(binary, ["--version"], {
      timeout: 5000,
      maxBuffer: 64 * 1024,
      cwd: workspacePath,
    });
    const version = /^agentshield\s+(\d+\.\d+\.\d+(?:[-+][a-z0-9.+-]+)?)$/i
      .exec(stdout.trim())?.[1];
    if (version) {
      cliVersionCache.set(binary, version);
    }
    output.appendLine(`AgentShield CLI (${binary}): ${version ?? "version unavailable"}`);
    return version;
  } catch (err: unknown) {
    output.appendLine(`AgentShield CLI (${binary}): ${err instanceof Error ? err.message : err}`);
    return undefined;
  }
}

function scanPolicySettings(config: vscode.WorkspaceConfiguration) {
  return {
    ignoreTests: config.get<boolean>("ignoreTests", true),
    configPath: config.get<string>("configPath", ""),
    rulesDir: config.get<string>("rulesDir", ""),
    baselinePath: config.get<string>("baselinePath", ""),
  };
}

function appendOptionalArg(args: string[], flag: string, value: string): void {
  const trimmed = value?.trim();
  if (trimmed) {
    args.push(flag, trimmed);
  }
}

export function buildScanArgs(
  workspacePath: string,
  ignoreTests: boolean,
  configPath = "",
  baselinePath = "",
  failOn = "",
  rulesDir = "",
  statusFile = ""
): string[] {
  const args = ["scan", workspacePath, "--format", "json"];
  if (ignoreTests) {
    args.push("--ignore-tests");
  }
  appendOptionalArg(args, "--config", configPath);
  appendOptionalArg(args, "--baseline", baselinePath);
  appendOptionalArg(args, "--fail-on", failOn);
  appendOptionalArg(args, "--rules-dir", rulesDir);
  appendOptionalArg(args, "--status-file", statusFile);
  return args;
}

function readStatusFile(statusFile: string): ScanStatus | null {
  try {
    if (!fs.existsSync(statusFile)) {
      return null;
    }
    return JSON.parse(fs.readFileSync(statusFile, "utf8")) as ScanStatus;
  } catch {
    return null;
  }
}

/**
 * Run `agentshield scan <workspacePath> --format json --status-file <tmp>`
 * and distinguish `no_adapter` (inconclusive workspace) from actual scan errors.
 */
export async function runScanDetailed(
  workspacePath: string,
  output: vscode.OutputChannel,
  execute: ScanExecutor = execFileAsync
): Promise<ScanResult> {
  const binary = findBinary();
  const config = vscode.workspace.getConfiguration("agentshield");
  const { ignoreTests, configPath, rulesDir, baselinePath } = scanPolicySettings(config);
  const failOn = config.get<string>("failOn", "");
  const timeout = config.get<number>("timeout", 30) * 1000;

  let statusDir: string | undefined;
  let statusFile: string | undefined;
  try {
    statusDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentshield-vscode-"));
    statusFile = path.join(statusDir, "status.json");
    const args = buildScanArgs(
      workspacePath, ignoreTests, configPath, baselinePath, failOn, rulesDir, statusFile
    );
    output.appendLine(`> ${binary} ${args.join(" ")}`);
    const { stdout } = await execute(binary, args, {
      timeout,
      maxBuffer: 10 * 1024 * 1024,
      cwd: workspacePath,
    });
    const report = parseReport(stdout, output);
    if (!report) {
      return { kind: "error", message: "Failed to parse AgentShield JSON output" };
    }
    if (report.tool_version) {
      cacheCliVersion(binary, report.tool_version);
    }
    return { kind: "report", report };
  } catch (err: unknown) {
    if (!statusFile) {
      const message = `Cannot create scan status file: ${String(err)}`;
      output.appendLine(message);
      return { kind: "error", message };
    }
    // Exit code 1 = findings found, stdout still has valid JSON
    if (isExecError(err) && err.code === 1 && err.stdout) {
      const report = parseReport(err.stdout, output);
      if (!report) {
        return { kind: "error", message: "Failed to parse AgentShield JSON output" };
      }
      if (report.tool_version) {
        cacheCliVersion(binary, report.tool_version);
      }
      return { kind: "report", report };
    }
    // Exit code 2 = no_adapter or scan_error (disambiguated via --status-file)
    if (isExecError(err) && err.code === 2) {
      const status = readStatusFile(statusFile);
      const stderrText = err.stderr || err.message;
      if (
        status?.outcome === "no_adapter"
        || (!status && /No suitable adapter found/i.test(stderrText))
      ) {
        output.appendLine(`No agent framework detected: ${stderrText}`);
        return { kind: "no_adapter", message: stderrText };
      }
      output.appendLine(`Scan error: ${stderrText}`);
      return { kind: "error", message: stderrText };
    }
    // Binary not found
    if (isExecError(err) && err.code === "ENOENT") {
      const msg = `Binary not found: "${binary}". Install via: cargo install agent-shield or download from GitHub Releases.`;
      output.appendLine(msg);
      vscode.window.showWarningMessage(
        `AgentShield binary not found. Install via "cargo install agent-shield" or download from GitHub Releases.`
      );
      return { kind: "error", message: msg };
    }
    const message = err instanceof Error ? err.message : String(err);
    output.appendLine(`Error: ${message}`);
    return { kind: "error", message };
  } finally {
    try {
      if (statusDir) fs.rmSync(statusDir, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup of temp status file
    }
  }
}

/**
 * Run `agentshield scan <workspacePath> --format json` and parse the output.
 *
 * Exit code 1 means findings above threshold — JSON is still valid on stdout.
 * Exit code 2 means scan error — no JSON output.
 */
export async function runScan(
  workspacePath: string,
  output: vscode.OutputChannel,
  execute: ScanExecutor = execFileAsync
): Promise<AgentShieldReport | null> {
  const binary = findBinary();
  const config = vscode.workspace.getConfiguration("agentshield");
  const { ignoreTests, configPath, rulesDir, baselinePath } = scanPolicySettings(config);
  const failOn = config.get<string>("failOn", "");
  const timeout = config.get<number>("timeout", 30) * 1000;

  const args = buildScanArgs(
    workspacePath,
    ignoreTests,
    configPath,
    baselinePath,
    failOn,
    rulesDir
  );

  output.appendLine(`> ${binary} ${args.join(" ")}`);

  try {
    const { stdout } = await execute(binary, args, {
      timeout,
      maxBuffer: 10 * 1024 * 1024,
      cwd: workspacePath,
    });
    const report = parseReport(stdout, output);
    if (report?.tool_version) {
      cacheCliVersion(binary, report.tool_version);
    }
    return report;
  } catch (err: unknown) {
    // Exit code 1 = findings found, stdout still has valid JSON
    if (isExecError(err) && err.code === 1 && err.stdout) {
      const report = parseReport(err.stdout, output);
      if (report?.tool_version) {
        cacheCliVersion(binary, report.tool_version);
      }
      return report;
    }
    // Exit code 2 = scan error
    if (isExecError(err) && err.code === 2) {
      output.appendLine(`Scan error: ${err.stderr || err.message}`);
      return null;
    }
    // Binary not found
    if (isExecError(err) && err.code === "ENOENT") {
      output.appendLine(
        `Binary not found: "${binary}". Install via: cargo install agent-shield or download from GitHub Releases.`
      );
      vscode.window.showWarningMessage(
        `AgentShield binary not found. Install via "cargo install agent-shield" or download from GitHub Releases.`
      );
      return null;
    }
    // Timeout or other error
    output.appendLine(`Error: ${err instanceof Error ? err.message : err}`);
    return null;
  }
}

interface FixSelection {
  filePath: string;
  ruleId: string;
  fingerprint: string;
  line: number;
}

type FixResult = { success: true } | { success: false; message: string };

/** Run workspace remediation or apply the fix for a selected diagnostic. */
export async function runFix(
  workspacePath: string,
  output: vscode.OutputChannel,
  selection?: FixSelection,
  execute: ScanExecutor = execFileAsync
): Promise<FixResult> {
  const binary = findBinary();
  const args = ["fix", selection?.filePath ?? workspacePath];
  if (selection) {
    if (
      !selection.filePath
      || !/^[0-9a-f]{64}$/i.test(selection.fingerprint)
      || !Number.isSafeInteger(selection.line)
      || selection.line < 1
    ) {
      return { success: false, message: "Rescan before applying a fix to this finding." };
    }
    args.push(
      "--rules", selection.ruleId,
      "--fingerprint", selection.fingerprint,
      "--line", String(selection.line),
      "--scan-root", workspacePath
    );
  }
  const config = vscode.workspace.getConfiguration("agentshield");
  const { ignoreTests, configPath, rulesDir, baselinePath } = scanPolicySettings(config);
  if (ignoreTests) {
    args.push("--ignore-tests");
  }
  appendOptionalArg(args, "--config", configPath);
  appendOptionalArg(args, "--rules-dir", rulesDir);
  appendOptionalArg(args, "--baseline", baselinePath);

  output.appendLine(`> ${binary} ${args.join(" ")}`);

  try {
    const { stdout, stderr } = await execute(binary, args, {
      timeout: 30000,
      maxBuffer: 10 * 1024 * 1024,
      cwd: workspacePath,
    });
    if (stdout) {
      output.appendLine(stdout);
    }
    if (stderr) {
      output.appendLine(stderr);
    }
    return { success: true };
  } catch (err: unknown) {
    const details = (isExecError(err) && err.stderr?.trim())
      || (err instanceof Error ? err.message : String(err));
    output.appendLine(`Fix error: ${details}`);
    if (
      /(?:unexpected|unknown) argument ['"]--(?:fingerprint|line|scan-root|config|rules-dir|ignore-tests|baseline)['"]/i.test(details)
      || (!selection && /required arguments were not provided:[\s\S]*--fingerprint/i.test(details))
    ) {
      return {
        success: false,
        message: "This fix requires a newer AgentShield CLI. Update the CLI configured in agentshield.binaryPath or on PATH.",
      };
    }
    if (isExecError(err) && err.code === "ENOENT") {
      return {
        success: false,
        message: `AgentShield CLI not found (${binary}). Check agentshield.binaryPath or PATH.`,
      };
    }
    const message = details.split(/\r?\n/, 1)[0]
      .replace(/^Error: (?:Configuration error: |Rule error \([^)]+\): )?/, "");
    return { success: false, message };
  }
}

/**
 * Run `agentshield suppress <fingerprint> --reason <reason>` honoring `agentshield.configPath`.
 */
export async function runSuppress(
  workspacePath: string,
  output: vscode.OutputChannel,
  fingerprint: string,
  reason: string,
  execute: ScanExecutor = execFileAsync
): Promise<FixResult> {
  const binary = findBinary();
  const config = vscode.workspace.getConfiguration("agentshield");
  const { configPath, rulesDir, ignoreTests } = scanPolicySettings(config);
  const args = ["suppress", fingerprint, "--reason", reason, "--scan-root", workspacePath];
  if (ignoreTests) args.push("--ignore-tests");
  appendOptionalArg(args, "--rules-dir", rulesDir);
  appendOptionalArg(args, "--config", configPath);

  output.appendLine(`> ${binary} ${args.join(" ")}`);

  try {
    const { stdout, stderr } = await execute(binary, args, {
      timeout: 30000,
      maxBuffer: 10 * 1024 * 1024,
      cwd: workspacePath,
    });
    if (stdout) {
      output.appendLine(stdout);
    }
    if (stderr) {
      output.appendLine(stderr);
    }
    return { success: true };
  } catch (err: unknown) {
    const details = (isExecError(err) && err.stderr?.trim())
      || (err instanceof Error ? err.message : String(err));
    output.appendLine(`Suppress error: ${details}`);
    return {
      success: false,
      message: /(?:unexpected|unknown) argument ['"]--(?:scan-root|rules-dir|ignore-tests)/i.test(details)
        ? "Suppression requires a newer AgentShield CLI. Update agentshield.binaryPath or PATH."
        : "Could not suppress the finding. See the AgentShield Output channel.",
    };
  }
}

export function parseReport(
  stdout: string,
  output: vscode.OutputChannel
): AgentShieldReport | null {
  try {
    return JSON.parse(stdout) as AgentShieldReport;
  } catch {
    output.appendLine(`Failed to parse JSON output: ${stdout.slice(0, 200)}`);
    return null;
  }
}

interface ExecError extends Error {
  code: number | string;
  stdout: string;
  stderr: string;
}

function isExecError(err: unknown): err is ExecError {
  return err instanceof Error && "code" in err;
}

/**
 * Resolve a finding's file path to an absolute path within the workspace.
 */
export function resolveFilePath(
  file: string,
  workspacePath: string
): string {
  if (path.isAbsolute(file)) {
    return file;
  }
  return path.join(workspacePath, file);
}

