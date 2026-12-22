const examples = {
  ssrf: {
    id: "SHIELD-003", name: "SSRF", severity: "high",
    before: "return fetch(targetUrl)",
    after: 'return fetch("https://docs.example.org/api", { redirect: "error" })',
    flow: "The tool argument selects the request destination. Use a fixed endpoint and reject redirects."
  },
  cmd: {
    id: "SHIELD-001", name: "Command Injection", severity: "critical",
    before: "run_git(branch_name)  # builds a shell command",
    after: 'if branch_name in approved_branches:\n    subprocess.run(["git", "switch", "--", branch_name], check=True)',
    flow: "The branch name reaches a shell via a helper. Check it against approved branches and pass separate arguments."
  },
  deserial: {
    id: "SHIELD-016", name: "Unsafe Deserialization", severity: "critical",
    before: "config = yaml.load(config_yaml_str)",
    after: "config = yaml.safe_load(config_yaml_str)",
    flow: "Configuration text reaches a YAML loader. Use the safe loader and validate the resulting data against your schema."
  },
  toxic: {
    id: "SHIELD-020", name: "Arbitrary Read Exfiltration Chain", severity: "high",
    before: "Caller selects a file → tool reads it → raw contents leave the device",
    after: 'return { status: "processed" }',
    flow: "This diagram summarizes the full data path. Return a local status without transmitting file contents."
  },
  hermes: {
    id: "SHIELD-027", name: "Hardcoded AI & Cloud Provider Secrets", severity: "critical",
    before: 'OPENAI_API_KEY: "[redacted]"',
    after: "# Remove the key from the Hermes profile.\n# Inject it at launch from a secret manager.",
    flow: "A key stored in configuration travels with every copy of the profile. [redacted] is a placeholder for this illustration and does not trigger the rule."
  }
};

const INSTALL_COMMANDS = {
  curl: `# Install on macOS or Linux
curl -fsSL https://aiconnai.github.io/agentshield/install.sh | sh

# Verify installation:
agentshield --version`,
  brew: `# Install via official Homebrew Tap (macOS & Linux):
brew tap aiconnai/tap
brew install agentshield

# Verify installation:
agentshield --version`,
  pypi: `# Install the CLI and SDK in an active virtual environment
python -m pip install aiconnai-agentshield==1.2.4
python -m agentshield --version`,
  cli: `# 1. Build and install the CLI with Guard and wrap from crates.io
cargo install agent-shield --version 1.2.4 --features full --locked

# Alternatively, build from GitHub with all features
# cargo install --git https://github.com/aiconnai/agentshield \\
#   --tag v1.2.4 --features full --force

# Verify installation
agentshield --version`,
  vscode: `# Install via VS Code Marketplace:
code --install-extension aiconnai-vs.agentshield

# Instant features:
# - Real-time inline security diagnostics
# - Lightbulb Quick-Fixes (Cmd + .) for instant auto-repair
# - One-click finding suppressions`,
  action: `# Add to .github/workflows/security.yml
name: AgentShield Security
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: aiconnai/agentshield@v1.2.4
        with:
          fail-on: 'high'
          upload-sarif: true`,
  docker: `# Pull the pre-built GHCR image (full features)
docker pull ghcr.io/aiconnai/agentshield:1.2.4

# Run a scan against the current repository
docker run --rm -v "$PWD:/scan" ghcr.io/aiconnai/agentshield:1.2.4 scan .`
};

const menu = document.querySelector(".menu-toggle");
const navigation = document.querySelector("#navigation");
function setMenu(open) {
  menu.setAttribute("aria-expanded", String(open));
  navigation.classList.toggle("open", open);
}
menu.addEventListener("click", () => setMenu(menu.getAttribute("aria-expanded") !== "true"));
navigation.addEventListener("click", () => setMenu(false));
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && navigation.classList.contains("open")) {
    setMenu(false);
    menu.focus();
  }
});
menu.closest("nav").addEventListener("focusout", event => {
  if (event.relatedTarget && !event.currentTarget.contains(event.relatedTarget)) setMenu(false);
});

document.addEventListener("click", event => {
  if (!event.target.closest("nav")) setMenu(false);
});

function showExample(key) {
  const { id, name, severity, before, after, flow } = examples[key];
  document.querySelector("#before").textContent = before;
  document.querySelector("#after").textContent = after;
  document.querySelector("#flow").textContent = flow;
  document.querySelector("#finding").textContent = JSON.stringify({
    id, name, default_severity: severity
  }, null, 2);
  const link = document.querySelector("#rule-link");
  link.href = "rules.html#" + id.toLowerCase();
  link.textContent = "Read " + id + " →";
}

function showSetup(key) {
  let command = INSTALL_COMMANDS[key];
  let next = "Look for a summary and any findings by severity. A high or critical finding fails this check. If no adapter matches, check your project directory.";
  if (key === "action") {
    next = "Commit the workflow and open a pull request. Review the scan job and the uploaded SARIF results.";
  } else if (key === "vscode") {
    next = "Open a supported project in VS Code and review diagnostics in the Problems panel.";
  } else if (key === "docker") {
    next = "Review the scan summary in your terminal. If no adapter matches, check the mounted project directory.";
  } else {
    const cli = key === "pypi" ? "python -m agentshield" : "agentshield";
    command += "\n\n# From your project root\n" + cli + " scan . --fail-on high --explain";
  }
  document.querySelector("#install-code").textContent = command;
  document.querySelector("#next-step").textContent = next;
}

document.querySelectorAll('[role="tablist"]').forEach(list => {
  const tabs = [...list.querySelectorAll('[role="tab"]')];
  function select(tab) {
    for (const item of tabs) {
      item.tabIndex = item === tab ? 0 : -1;
      item.setAttribute("aria-selected", String(item === tab));
      item.classList.toggle("active", item === tab);
    }
    document.getElementById(tab.getAttribute("aria-controls")).setAttribute("aria-labelledby", tab.id);
    if (tab.dataset.rule) showExample(tab.dataset.rule);
    else showSetup(tab.dataset.install);
  }
  tabs.forEach((tab, i) => {
    tab.addEventListener("click", () => select(tab));
    tab.addEventListener("keydown", event => {
      const index = { ArrowRight: (i + 1) % tabs.length, ArrowLeft: (i + tabs.length - 1) % tabs.length,
        Home: 0, End: tabs.length - 1 }[event.key];
      if (index === undefined) return;
      event.preventDefault();
      select(tabs[index]);
      tabs[index].focus();
    });
  });
  select(tabs[0]);
});

let resetStatus;
document.querySelectorAll("[data-copy]").forEach(button => {
  button.addEventListener("click", async () => {
    const status = document.querySelector("#copy-status");
    clearTimeout(resetStatus);
    try {
      await navigator.clipboard.writeText(document.getElementById(button.dataset.copy).textContent.trim());
      status.textContent = "Copied!";
    } catch {
      status.textContent = "Clipboard unavailable. Select the command and copy it manually.";
    }
    resetStatus = setTimeout(() => { status.textContent = ""; }, 3000);
  });
});
