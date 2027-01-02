use std::io;
use std::path::Path;
use std::sync::Arc;

use crate::config::ScanPathFilter;

use super::walk::{CheckedDir, DetectionRoot, lexical_absolute};

pub(super) struct McpProject {
    pub(super) scan: Arc<CheckedDir>,
    pub(super) ancestor_metadata: Option<Arc<CheckedDir>>,
}

impl McpProject {
    pub(super) fn detect(root: &Path, filter: &ScanPathFilter) -> Option<Self> {
        let scan = DetectionRoot::open(root, filter)?;
        Self::detect_in(&scan)
    }

    pub(super) fn detect_in(scan: &DetectionRoot<'_>) -> Option<Self> {
        let (matched, ancestor_metadata) = find_metadata(scan);
        matched.then_some(Self {
            scan: Arc::clone(&scan.checked),
            ancestor_metadata,
        })
    }

    pub(super) fn for_load(root: &Path, filter: &ScanPathFilter) -> io::Result<Self> {
        let scan = DetectionRoot::from_checked(CheckedDir::open(root)?, filter);
        let (_, ancestor_metadata) = find_metadata(&scan);
        Ok(Self {
            scan: scan.checked,
            ancestor_metadata,
        })
    }
}

fn find_metadata(scan: &DetectionRoot<'_>) -> (bool, Option<Arc<CheckedDir>>) {
    if has_mcp_metadata(scan) {
        return (true, None);
    }
    let (sdk, tool_surface) = contains_mcp_source(scan);
    let ancestor_metadata = tool_surface.then(|| ancestor_metadata_root(scan)).flatten();
    (sdk || ancestor_metadata.is_some(), ancestor_metadata)
}

fn ancestor_metadata_root(scan: &DetectionRoot<'_>) -> Option<Arc<CheckedDir>> {
    if has_git_boundary(&scan.checked) {
        return None;
    }
    let absolute = lexical_absolute(scan.path()).ok()?;
    for path in absolute
        .ancestors()
        .skip(1)
        .take_while(|path| path.parent().is_some())
    {
        let ancestor = scan.ancestor(path).ok()?;
        if has_mcp_metadata(&ancestor) {
            return Some(ancestor.checked);
        }
        if has_git_boundary(&ancestor.checked) {
            break;
        }
    }
    None
}

fn has_git_boundary(directory: &CheckedDir) -> bool {
    !matches!(
        directory.kind(&directory.path().join(".git")),
        Err(error) if error.kind() == io::ErrorKind::NotFound
    )
}

fn has_mcp_metadata(directory: &DetectionRoot<'_>) -> bool {
    let root = directory.path();
    directory
        .read(&root.join("package.json"))
        .is_some_and(|content| {
            content.contains("@modelcontextprotocol/sdk") || content.contains("mcp-server")
        })
        || directory
            .read(&root.join("pyproject.toml"))
            .is_some_and(|content| content.contains("mcp"))
        || directory
            .read(&root.join("requirements.txt"))
            .is_some_and(|content| {
                content
                    .lines()
                    .map(str::trim)
                    .any(|line| line.starts_with("mcp"))
            })
        || directory.is_file(&root.join("mcp.json"))
        || directory.is_file(&root.join("mcp-config.json"))
}

fn contains_mcp_source(root: &DetectionRoot<'_>) -> (bool, bool) {
    let mut tool_surface = false;
    for entry in root.walk() {
        let path = entry.path();
        if super::mcp::is_test_file_in(root.path(), path) {
            continue;
        }
        let extension = path.extension().and_then(|extension| extension.to_str());
        if !matches!(
            extension,
            Some("py" | "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs")
        ) {
            continue;
        }
        let Some(content) = root.read(path) else {
            continue;
        };
        if extension == Some("py") {
            if content.contains("from mcp") || content.contains("import mcp") {
                return (true, true);
            }
            tool_surface |= content.contains("@server.tool");
        } else {
            if content.contains("@modelcontextprotocol/sdk") || content.contains("McpServer") {
                return (true, true);
            }
            tool_surface |= content.contains(".registerTool(") || content.contains(".tool(");
        }
    }
    (false, tool_surface)
}
