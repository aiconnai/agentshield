import { execFile } from "child_process";
import { promisify } from "util";
import * as path from "path";
import * as vscode from "vscode";
import { AgentShieldReport } from "./types";

const execFileAsync = promisify(execFile);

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
  try {
    const { stdout } = await execute(binary, ["--version"], {
      timeout: 5000,
      maxBuffer: 64 * 1024,
      cwd: workspacePath,
    });
    const version = /^agentshield\s+(\d+\.\d+\.\d+(?:[-+][a-z0-9.+-]+)?)$/i
      .exec(stdout.trim())?.[1];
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
  rulesDir = ""
): string[] {
  const args = ["scan", workspacePath, "--format", "json"];
  if (ignoreTests) {
    args.push("--ignore-tests");
  }
  appendOptionalArg(args, "--config", configPath);
  appendOptionalArg(args, "--baseline", baselinePath);
  appendOptionalArg(args, "--fail-on", failOn);
  appendOptionalArg(args, "--rules-dir", rulesDir);
  return args;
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
    return parseReport(stdout, output);
  } catch (err: unknown) {
    // Exit code 1 = findings found, stdout still has valid JSON
    if (isExecError(err) && err.code === 1 && err.stdout) {
      return parseReport(err.stdout, output);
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
    const config = vscode.workspace.getConfiguration("agentshield");
    const { ignoreTests, configPath, rulesDir, baselinePath } = scanPolicySettings(config);
    if (ignoreTests) {
      args.push("--ignore-tests");
    }
    appendOptionalArg(args, "--config", configPath);
    appendOptionalArg(args, "--rules-dir", rulesDir);
    appendOptionalArg(args, "--baseline", baselinePath);
  }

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
      selection
      && /(?:unexpected|unknown) argument ['"]--(?:fingerprint|line|scan-root|config|rules-dir|ignore-tests|baseline)['"]/i.test(details)
    ) {
      return {
        success: false,
        message: "Single-finding Quick Fix requires a newer AgentShield CLI. Update the CLI configured in agentshield.binaryPath or on PATH.",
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
 * Run `agentshield suppress <fingerprint> --reason <reason>`.
 */
export async function runSuppress(
  workspacePath: string,
  output: vscode.OutputChannel,
  fingerprint: string,
  reason: string,
  execute: ScanExecutor = execFileAsync
): Promise<boolean> {
  const binary = findBinary();
  const args = ["suppress", fingerprint, "--reason", reason];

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
    return true;
  } catch (err: unknown) {
    output.appendLine(`Suppress error: ${err instanceof Error ? err.message : err}`);
    return false;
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

