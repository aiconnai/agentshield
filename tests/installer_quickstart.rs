//! Exercise the examples as printed, without running the installer or a shell.
use std::process::Command;

#[test]
fn installer_examples_run_in_a_supported_project() {
    let script = std::fs::read_to_string("install.sh").unwrap();
    assert_eq!(script, std::fs::read_to_string("docs/install.sh").unwrap());
    let (_, quickstart) = script.split_once("Quick Start:").unwrap();
    let commands: Vec<_> = quickstart
        .lines()
        .filter_map(|line| {
            let (_, rest) = line.split_once("${GREEN}agentshield ")?;
            Some(rest.split_once("${RESET}").unwrap().0)
        })
        .collect();
    assert_eq!(commands, ["scan .", "scan . --explain", "fix . --dry-run"]);
    for command in commands {
        let output = Command::new(env!("CARGO_BIN_EXE_agentshield"))
            .current_dir("tests/fixtures/mcp_servers/safe_calculator")
            .args(command.split_whitespace())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{command}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
