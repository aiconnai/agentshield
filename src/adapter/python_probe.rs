//! Source import probes shared by Python framework detectors.

use std::cell::RefCell;
use std::collections::BTreeSet;

use super::walk::{DetectionRoot, SourceWalker};

pub(super) const AUTOGEN_IMPORTS: &[&str] = &[
    "from autogen",
    "import autogen",
    "from autogen.agentchat",
    "from autogen_agentchat",
];

pub(super) const CREWAI_IMPORTS: &[&str] = &[
    "from crewai",
    "import crewai",
    "from crewai_tools",
    "import crewai_tools",
];

pub(super) const LANGCHAIN_IMPORTS: &[&str] = &[
    "from langchain",
    "import langchain",
    "from langgraph",
    "import langgraph",
];

pub(super) const LLAMA_INDEX_IMPORTS: &[&str] = &[
    "from llama_index",
    "import llama_index",
    "from llama_index.core",
];

pub(super) const SEMANTIC_KERNEL_IMPORTS: &[&str] = &[
    "from semantic_kernel",
    "import semantic_kernel",
    "@kernel_function",
];

/// Resume the checked source walk across Python framework probes. Remember
/// matching literals only, so later probes can stop at their first match
/// without reopening files already considered by an earlier probe.
pub(super) struct PythonImportProbe<'a> {
    directory: &'a DetectionRoot<'a>,
    state: RefCell<PythonProbeState<'a>>,
}

struct PythonProbeState<'a> {
    walk: SourceWalker<'a>,
    found: BTreeSet<&'static str>,
}

impl<'a> PythonImportProbe<'a> {
    pub(super) fn new(directory: &'a DetectionRoot<'a>) -> Self {
        Self {
            directory,
            state: RefCell::new(PythonProbeState {
                walk: directory.walk(),
                found: BTreeSet::new(),
            }),
        }
    }

    pub(super) fn has_import(&self, needles: &[&str]) -> bool {
        let mut state = self.state.borrow_mut();
        let PythonProbeState { walk, found } = &mut *state;
        let matches =
            |found: &BTreeSet<&'static str>| needles.iter().any(|needle| found.contains(*needle));
        if matches(found) {
            return true;
        }
        for entry in walk {
            let Some(content) = self.directory.read_python_source(entry.path()) else {
                continue;
            };
            for needle in [
                AUTOGEN_IMPORTS,
                CREWAI_IMPORTS,
                LANGCHAIN_IMPORTS,
                LLAMA_INDEX_IMPORTS,
                SEMANTIC_KERNEL_IMPORTS,
            ]
            .into_iter()
            .flatten()
            .copied()
            {
                if !found.contains(needle) && content.contains(needle) {
                    found.insert(needle);
                }
            }
            if matches(found) {
                return true;
            }
        }
        false
    }
}

pub(super) fn has_recursive_python_import(root: &DetectionRoot<'_>, needles: &[&str]) -> bool {
    for entry in root.walk() {
        if root
            .read_python_source(entry.path())
            .is_some_and(|content| needles.iter().any(|needle| content.contains(needle)))
        {
            return true;
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ScanPathFilter;

    #[test]
    fn shared_python_probe_remembers_imports_seen_for_another_framework() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("first.py"), "from crewai import Agent\n").unwrap();
        std::fs::write(
            dir.path().join("last.py"),
            "from semantic_kernel import Kernel\n",
        )
        .unwrap();
        let filter = ScanPathFilter::for_ignore_tests(false);
        let directory = DetectionRoot::open(dir.path(), &filter).unwrap();
        let probe = PythonImportProbe::new(&directory);

        assert!(probe.has_import(SEMANTIC_KERNEL_IMPORTS));
        assert!(probe.has_import(CREWAI_IMPORTS));
        assert!(!probe.has_import(LANGCHAIN_IMPORTS));
        assert_eq!(
            filter
                .coverage()
                .snapshot_details(dir.path())
                .gaps()
                .count(),
            0
        );
    }
}
