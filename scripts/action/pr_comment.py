#!/usr/bin/env python3
"""Pure, testable PR security summary comment builder for `action.yml` (stdlib only)."""

from __future__ import annotations

from typing import Any


def build_pr_comment(
    scan_outcome: str,
    finding_count: int,
    exit_code: str,
    footer: str,
    sarif_data: dict[str, Any] | None = None,
) -> str:
    """Render the Markdown summary posted on Pull Requests."""
    header = "### 🛡️ AgentShield Security Report\n\n"

    if scan_outcome == "passed":
        return (
            f"{header}"
            f"✅ **Security gate passed.** {finding_count} finding(s) remained below the policy threshold.\n\n"
            f"{footer}"
        )
    if scan_outcome == "no_adapter_allowed":
        return (
            f"{header}"
            "ℹ️ **No supported AgentShield adapter found (`strict=false`).** "
            "No security analysis was performed; step permitted to continue.\n\n"
            f"{footer}"
        )
    if scan_outcome in ("no_adapter_error", "scan_error"):
        reason = (
            "no supported adapter found for scanned path"
            if scan_outcome == "no_adapter_error"
            else f"scanner exit code `{exit_code or 'unknown'}`"
        )
        return (
            f"{header}"
            f"❌ **AgentShield scan did not complete cleanly ({reason}).** "
            "Check workflow logs for details.\n\n"
            f"{footer}"
        )
    if finding_count > 0:
        findings_table = ""
        has_fixable = False
        if isinstance(sarif_data, dict):
            rows: list[str] = []
            for run in sarif_data.get("runs", []):
                if not isinstance(run, dict):
                    continue
                results = run.get("results", [])
                if not isinstance(results, list):
                    continue
                for item in results:
                    if not isinstance(item, dict):
                        continue
                    props = item.get("properties") or {}
                    if "autofixable" in props:
                        if props["autofixable"] is True:
                            has_fixable = True
                    elif item.get("ruleId") in ("SHIELD-009", "SHIELD-016"):
                        has_fixable = True
                for item in results[:15]:
                    if not isinstance(item, dict):
                        continue
                    rule_id = item.get("ruleId", "SHIELD")
                    level = str(item.get("level", "error")).upper()
                    sev_icon = "🔴" if level == "ERROR" else "🟡"
                    loc = (item.get("locations") or [{}])[0].get("physicalLocation", {})
                    file_uri = loc.get("artifactLocation", {}).get("uri", "")
                    line = loc.get("region", {}).get("startLine", 1)
                    msg = str(item.get("message", {}).get("text", "")).replace("|", "\\|")
                    rows.append(
                        f"| `{rule_id}` | {sev_icon} {level} | `{file_uri}:{line}` | {msg} |\n"
                    )
            if rows:
                findings_table = (
                    "| Rule | Severity | Location | Message |\n"
                    "|---|---|---|---|\n"
                    + "".join(rows)
                    + "\n"
                )

        quick_fix = (
            "#### 💡 Quick Fix\n"
            "Run `agentshield fix .` locally to automatically remediate unpinned dependencies (`SHIELD-009`) and unsafe deserializers (`SHIELD-016`).\n\n"
            if has_fixable
            else ""
        )
        return (
            f"{header}"
            f"⚠️ **Security policy gate failed (`exit=1`).** {finding_count} finding(s) reported.\n\n"
            f"{findings_table}"
            f"{quick_fix}"
            f"{footer}"
        )
    return (
        f"{header}"
        "❌ **Security policy gate failed (`exit=1`).** Check workflow logs for details.\n\n"
        f"{footer}"
    )
