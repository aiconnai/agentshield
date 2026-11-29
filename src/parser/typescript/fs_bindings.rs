//! Import- and receiver-aware resolution of Node/Deno/Bun filesystem sinks.
//!
//! Arbitrary object methods named `writeFile` or `readFile` (such as
//! `FileHandle.prototype.writeFile(data)` on an already-opened handle) must not
//! be conflated with `fs` / `fs.promises` / `fs-extra` path-taking sinks.

use std::collections::{HashMap, HashSet};

use once_cell::sync::Lazy;
use regex::Regex;

use crate::ir::execution_surface::FileOpType;

const FS_MODULE: &str = r#"["'](?:(?:node:)?fs(?:/promises)?|fs-extra|graceful-fs)["']"#;

/// Canonical filesystem method names tracked by AgentShield.
const FS_METHOD_NAMES: &[&str] = &[
    "readFile",
    "readFileSync",
    "writeFile",
    "writeFileSync",
    "appendFile",
    "appendFileSync",
    "unlink",
    "unlinkSync",
    "readdir",
    "readdirSync",
];

/// Methods whose first argument can legitimately be a numeric file descriptor
/// (`fd: number`) rather than a filesystem path.
#[cfg(feature = "typescript")]
const FD_CAPABLE_METHODS: &[&str] = &[
    "readFile",
    "readFileSync",
    "writeFile",
    "writeFileSync",
    "appendFile",
    "appendFileSync",
];

/// Default module/namespace identifiers treated as filesystem receivers even
/// in snippet inputs without explicit `import` statements.
const DEFAULT_FS_NAMESPACES: &[&str] = &[
    "fs",
    "fs.promises",
    "fsp",
    "fsPromises",
    "fse",
    "fsExtra",
    "nodeFs",
];

const DIRECT_NAMESPACE_SINKS: &[&str] = &[
    "Deno.readTextFile",
    "Deno.writeTextFile",
    "Deno.readFile",
    "Deno.writeFile",
    "Bun.file",
];

static IMPORT_NAMED_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(&format!(
        r"import\s+(?:type\s+)?(?:(\w+)\s*,\s*)?\{{([^}}]*)\}}\s*from\s*{FS_MODULE}"
    ))
    .expect("static regex pattern is valid")
});

static IMPORT_MODULE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(&format!(
        r"import\s+(?:(\w+)|\*\s*as\s+(\w+))\s+from\s*{FS_MODULE}"
    ))
    .expect("static regex pattern is valid")
});

static REQUIRE_MODULE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(&format!(
        r"(?:const|let|var|import)\s+(\w+)\s*(?::[^=]+)?=\s*(?:await\s+)?(?:require|import)\(\s*{FS_MODULE}\s*\)"
    ))
    .expect("static regex pattern is valid")
});

static REQUIRE_DESTRUCTURE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(&format!(
        r"(?:const|let|var)\s*\{{([^}}]*)\}}\s*(?::[^=]+)?=\s*(?:await\s+)?(?:require|import)\(\s*{FS_MODULE}\s*\)"
    ))
    .expect("static regex pattern is valid")
});

static PROMISES_ALIAS_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:const|let|var)\s+(\w+)\s*(?::[^=]+)?=\s*(\w+)\.promises\b")
        .expect("static regex pattern is valid")
});

static PROMISES_DESTRUCTURE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:const|let|var)\s*\{([^}]*)\}\s*(?::[^=]+)?=\s*(\w+)\.promises\b")
        .expect("static regex pattern is valid")
});

/// How a TypeScript/JavaScript file refers to filesystem operations.
#[derive(Debug, Default, Clone)]
pub(crate) struct FsBindings {
    /// Local names bound to `fs`, `fs/promises`, `fs-extra`, etc.
    modules: HashSet<String>,
    /// Local names bound directly to a known fs method, mapped to canonical name.
    imported_functions: HashMap<String, String>,
}

impl FsBindings {
    pub(crate) fn from_source(content: &str) -> Self {
        let mut bindings = Self::default();

        for cap in IMPORT_NAMED_RE.captures_iter(content) {
            if let Some(default) = cap.get(1) {
                bindings.modules.insert(default.as_str().to_string());
            }
            bindings.add_specifiers(&cap[2], " as ");
        }
        for cap in IMPORT_MODULE_RE.captures_iter(content) {
            if let Some(name) = cap.get(1).or_else(|| cap.get(2)) {
                bindings.modules.insert(name.as_str().to_string());
            }
        }
        for cap in REQUIRE_MODULE_RE.captures_iter(content) {
            bindings.modules.insert(cap[1].to_string());
        }
        for cap in REQUIRE_DESTRUCTURE_RE.captures_iter(content) {
            bindings.add_specifiers(&cap[1], ":");
        }
        for cap in PROMISES_ALIAS_RE.captures_iter(content) {
            if bindings.is_fs_module_name(&cap[2]) {
                bindings.modules.insert(cap[1].to_string());
            }
        }
        for cap in PROMISES_DESTRUCTURE_RE.captures_iter(content) {
            if bindings.is_fs_module_name(&cap[2]) {
                bindings.add_specifiers(&cap[1], ":");
            }
        }

        bindings
    }

    fn is_fs_module_name(&self, name: &str) -> bool {
        DEFAULT_FS_NAMESPACES.contains(&name) || self.modules.contains(name)
    }

    fn add_specifiers(&mut self, specifiers: &str, rename: &str) {
        for specifier in specifiers.split(',') {
            let (imported, local) = match specifier.split_once(rename) {
                Some((imported, local)) => (imported.trim(), local.trim()),
                None => (specifier.trim(), specifier.trim()),
            };
            if FS_METHOD_NAMES.contains(&imported) && !local.is_empty() {
                self.imported_functions
                    .insert(local.to_string(), imported.to_string());
            }
        }
    }

    /// Resolve `func_name` to its canonical `fs` method name when `func_name`
    /// targets Node's `fs` / `fs/promises` / `fs-extra` APIs.
    fn canonical_fs_method<'a>(&'a self, func_name: &'a str) -> Option<&'a str> {
        if let Some((receiver, method)) = func_name.rsplit_once('.') {
            if !FS_METHOD_NAMES.contains(&method) {
                return None;
            }
            let receiver_is_fs = self.is_fs_module_name(receiver)
                || receiver
                    .strip_suffix(".promises")
                    .is_some_and(|base| self.is_fs_module_name(base));
            return receiver_is_fs.then_some(method);
        }

        if FS_METHOD_NAMES.contains(&func_name) {
            return Some(func_name);
        }

        self.imported_functions.get(func_name).map(String::as_str)
    }

    /// Whether `func_name` is a filesystem path/handle sink.
    pub(crate) fn is_file_sink(&self, func_name: &str) -> bool {
        DIRECT_NAMESPACE_SINKS.contains(&func_name) || self.canonical_fs_method(func_name).is_some()
    }

    /// Determine read/write/delete/list category for `func_name`.
    pub(crate) fn file_op_type(&self, func_name: &str) -> FileOpType {
        let canonical = self.canonical_fs_method(func_name).unwrap_or(func_name);
        if canonical.contains("write")
            || canonical.contains("Write")
            || canonical.contains("append")
        {
            FileOpType::Write
        } else if canonical.contains("unlink") {
            FileOpType::Delete
        } else if canonical.contains("readdir") {
            FileOpType::List
        } else {
            FileOpType::Read
        }
    }

    /// Whether the first argument of `func_name` can be a numeric `fd: number`.
    #[cfg(feature = "typescript")]
    pub(crate) fn accepts_file_descriptor(&self, func_name: &str) -> bool {
        self.canonical_fs_method(func_name)
            .is_some_and(|method| FD_CAPABLE_METHODS.contains(&method))
    }
}
