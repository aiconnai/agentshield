//! Stateless domain predicates, path classifiers, and sanitizer name matching.
//!
//! Kept at the root of the internal dependency graph (no imports from
//! `config`, `ir`, `parser`, `adapter`, `analysis`, or `rules`) so lower and
//! upper layers can share classification semantics without cycles.

use std::path::Path;

use once_cell::sync::Lazy;
use regex::Regex;

/// Check if a file path relative to `root` belongs to a test file or test directory.
///
/// Strips `root` from `path` before inspecting directory components so that
/// scanning a target directory located under a parent `test/` or `tests/` path
/// (such as `tests/fixtures/...`) does not falsely classify every file inside
/// the target as a test file.
pub fn is_test_file_in(root: &Path, path: &Path) -> bool {
    let relative = path.strip_prefix(root).unwrap_or(path);
    is_test_file(relative)
}

/// A subtree can be excluded when one of its root-relative components is a
/// conventional test directory. File-name patterns do not apply to directories.
pub(crate) fn is_test_directory_in(root: &Path, path: &Path) -> bool {
    path.strip_prefix(root)
        .is_ok_and(has_test_directory_component)
}

fn has_test_directory_component(path: &Path) -> bool {
    path.components().any(|component| {
        matches!(component, std::path::Component::Normal(name)
            if matches!(name.to_str(), Some("test" | "tests" | "__tests__" | "__pycache__")))
    })
}

/// Check if a file path belongs to a test file or test directory.
///
/// Matches common conventions across Python, TypeScript, and JavaScript:
/// - Directories: `test/`, `tests/`, `__tests__/`, `__pycache__/`
/// - Suffixes: `.test.{ts,js,tsx,jsx,py,sh}`, `.spec.{ts,js,tsx,jsx,py,sh}`
/// - Python conventions: `test_*.py`, `*_test.py`
/// - Config files: `conftest.py`, `jest.config.*`, `vitest.config.*`, `pytest.ini`, `setup.cfg`
pub fn is_test_file(path: &Path) -> bool {
    if has_test_directory_component(path) {
        return true;
    }

    let file_name = match path.file_name() {
        Some(n) => n.to_string_lossy(),
        None => return false,
    };
    let file_name = file_name.as_ref();

    if matches!(file_name, "conftest.py" | "pytest.ini" | "setup.cfg")
        || file_name.starts_with("jest.config.")
        || file_name.starts_with("vitest.config.")
    {
        return true;
    }

    if file_name.ends_with(".py")
        && (file_name.starts_with("test_") || file_name.ends_with("_test.py"))
    {
        return true;
    }

    for suffix in [
        ".test.ts",
        ".test.js",
        ".test.tsx",
        ".test.jsx",
        ".test.py",
        ".test.sh",
        ".spec.ts",
        ".spec.js",
        ".spec.tsx",
        ".spec.jsx",
        ".spec.py",
        ".spec.sh",
    ] {
        if file_name.ends_with(suffix) {
            return true;
        }
    }

    false
}

/// Heuristic: does this variable/header name look like it holds a credential?
pub(crate) fn looks_sensitive_name(name: &str) -> bool {
    let matches_pattern = |needle: &str| -> bool {
        name.as_bytes()
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
    };

    let starts_with_ci = |prefix: &str| -> bool {
        name.len() >= prefix.len()
            && name.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
    };

    let ends_with_ci = |suffix: &str| -> bool {
        name.len() >= suffix.len()
            && name.as_bytes()[name.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
    };

    matches_pattern("SECRET")
        || matches_pattern("TOKEN")
        || matches_pattern("PASSWORD")
        || matches_pattern("CREDENTIAL")
        || matches_pattern("AUTHORIZATION")
        || matches_pattern("AUTHENTICAT")
        || starts_with_ci("AUTH_")
        || ends_with_ci("_AUTH")
        || name.eq_ignore_ascii_case("AUTH")
        || matches_pattern("_AUTH_")
        || matches_pattern("PRIVATE_KEY")
        || matches_pattern("API_KEY")
        || ends_with_ci("_KEY")
        || starts_with_ci("AWS_")
        || starts_with_ci("GH_")
        || starts_with_ci("GITHUB_")
}

static INSTALL_PATTERN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:pip3?|uv\s+pip)\s+install|npm\s+(?:install|i\b)|(?:yarn|pnpm)\s+add")
        .expect("static regex pattern is valid")
});

/// Classify commands that perform runtime package installation.
pub(crate) fn is_runtime_install_command(command: &str) -> bool {
    INSTALL_PATTERN.is_match(command)
}

/// Sanitizer category. A sanitizer is only safe for matching sink types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SanitizerCategory {
    Path,
    Network,
    Redaction,
    TypeCoercion,
}

impl SanitizerCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Network => "network",
            Self::Redaction => "redaction",
            Self::TypeCoercion => "type",
        }
    }
}

static PATH_SANITIZER_NAMES: &[&str] = &[
    "validatePath",
    "sanitizePath",
    "normalizePath",
    "resolvePath",
    "canonicalizePath",
    "realpath",
    "os.path.realpath",
];

static UNCONFINED_CANONICALIZER_NAMES: &[&str] = &[
    "path.resolve",
    "path.normalize",
    "resolve",
    "normalize",
    "os.path.abspath",
    "os.path.normpath",
    "abspath",
    "normpath",
];

static NETWORK_SANITIZER_NAMES: &[&str] = &[
    "validateUrl",
    "validateURL",
    "validateUri",
    "validateURI",
    "validateAllowedUrl",
    "validateAllowedURL",
    "validateAllowedUri",
    "validateAllowedURI",
    "allowlistUrl",
    "allowlistURL",
    "allowlistUri",
    "allowlistURI",
    "ensureAllowedUrl",
    "ensureAllowedURL",
    "ensureAllowedUri",
    "ensureAllowedURI",
    "assertAllowedUrl",
    "assertAllowedURL",
    "assertAllowedUri",
    "assertAllowedURI",
    "assertAllowedTarget",
    "assertPermittedUrl",
    "assertPermittedURL",
    "assertPermittedUri",
    "assertPermittedURI",
    "assertPermittedTarget",
    "ensurePermittedUrl",
    "ensurePermittedURL",
    "ensurePermittedUri",
    "ensurePermittedURI",
    "ensurePermittedTarget",
    "ensureAllowedTarget",
];

static TYPE_COERCION_SANITIZER_NAMES: &[&str] =
    &["parseInt", "parseFloat", "Number", "int", "float", "str"];

static REDACTION_SANITIZER_NAMES: &[&str] = &[
    "redactSecret",
    "redactSecrets",
    "redactToken",
    "redactCredentials",
    "maskSecret",
    "maskToken",
    "maskCredentials",
    "scrubSecret",
    "scrubToken",
    "scrubCredentials",
];

fn exact_or_method_match(name: &str, names: &[&str]) -> bool {
    if names.contains(&name) {
        return true;
    }

    name.rsplit('.')
        .next()
        .is_some_and(|method| names.contains(&method))
}

fn compact_lower(name: &str) -> String {
    name.chars()
        .filter(|ch| *ch != '_' && *ch != '-')
        .flat_map(char::to_lowercase)
        .collect()
}

/// Categorize a sanitizer helper by the sink family it protects.
pub fn sanitizer_category(name: &str) -> Option<SanitizerCategory> {
    if let Some((prefix, _)) = name.split_once(':') {
        return match prefix {
            "path" => Some(SanitizerCategory::Path),
            "network" => Some(SanitizerCategory::Network),
            "redaction" => Some(SanitizerCategory::Redaction),
            "type" => Some(SanitizerCategory::TypeCoercion),
            _ => None,
        };
    }

    if exact_or_method_match(name, REDACTION_SANITIZER_NAMES) {
        return Some(SanitizerCategory::Redaction);
    }

    if exact_or_method_match(name, PATH_SANITIZER_NAMES) {
        return Some(SanitizerCategory::Path);
    }

    if exact_or_method_match(name, NETWORK_SANITIZER_NAMES) {
        return Some(SanitizerCategory::Network);
    }

    if exact_or_method_match(name, TYPE_COERCION_SANITIZER_NAMES) {
        return Some(SanitizerCategory::TypeCoercion);
    }

    let lower = compact_lower(name);

    if (lower.starts_with("validate") || lower.starts_with("sanitize")) && lower.contains("path") {
        return Some(SanitizerCategory::Path);
    }

    if (lower.starts_with("validate")
        || lower.starts_with("allowlist")
        || lower.starts_with("ensureallowed")
        || lower.starts_with("ensurepermitted")
        || lower.starts_with("assertallowed")
        || lower.starts_with("assertpermitted"))
        && (lower.contains("url")
            || lower.contains("uri")
            || lower.contains("host")
            || lower.contains("domain"))
    {
        return Some(SanitizerCategory::Network);
    }

    if (lower.starts_with("assertallowed")
        || lower.starts_with("assertpermitted")
        || lower.starts_with("ensureallowed")
        || lower.starts_with("ensurepermitted"))
        && lower.contains("target")
    {
        return Some(SanitizerCategory::Network);
    }

    None
}

/// Check if a function name is a non-redaction input sanitizer.
#[allow(dead_code)]
pub fn is_sanitizer(name: &str) -> bool {
    matches!(
        sanitizer_category(name),
        Some(
            SanitizerCategory::Path | SanitizerCategory::Network | SanitizerCategory::TypeCoercion
        )
    )
}

#[allow(dead_code)]
pub fn is_redaction_sanitizer(name: &str) -> bool {
    matches!(sanitizer_category(name), Some(SanitizerCategory::Redaction))
}

/// Whether `name` canonicalizes a path without confining it to a root.
#[cfg_attr(not(test), allow(dead_code))]
pub fn is_unconfined_canonicalizer(name: &str) -> bool {
    exact_or_method_match(name, UNCONFINED_CANONICALIZER_NAMES)
}

/// Sanitizer label for `var = name(...)`, or `None` when the assignment does
/// not sanitize `var`.
pub fn assignment_sanitizer_label(name: &str, var: &str, scope_text: &str) -> Option<String> {
    match sanitizer_category(name) {
        Some(SanitizerCategory::Redaction) => return None,
        Some(_) => return sanitizer_label(name),
        None => {}
    }
    (is_unconfined_canonicalizer(name) && has_containment_check(var, scope_text))
        .then(|| format!("{}:{name}", SanitizerCategory::Path.as_str()))
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

fn has_word_boundary_before(text: &str, byte_index: usize) -> bool {
    text[..byte_index]
        .chars()
        .next_back()
        .is_none_or(|ch| !is_word_char(ch))
}

fn has_word_boundary_after(text: &str, byte_index: usize) -> bool {
    text[byte_index..]
        .chars()
        .next()
        .is_none_or(|ch| !is_word_char(ch))
}

fn contains_word_identifier(haystack: &str, var: &str) -> bool {
    let mut offset = 0;
    while let Some(pos) = haystack[offset..].find(var) {
        let start = offset + pos;
        let end = start + var.len();
        if has_word_boundary_before(haystack, start) && has_word_boundary_after(haystack, end) {
            return true;
        }
        let step = haystack[start..].chars().next().map_or(1, char::len_utf8);
        offset = start + step;
    }
    false
}

fn has_call_with_var_arg(
    scope_text: &str,
    callee: &str,
    require_boundary_before: bool,
    var: &str,
) -> bool {
    let mut offset = 0;
    while let Some(pos) = scope_text[offset..].find(callee) {
        let start = offset + pos;
        let after_callee = start + callee.len();
        if !require_boundary_before || has_word_boundary_before(scope_text, start) {
            let rest = scope_text[after_callee..].trim_start();
            if let Some(after_paren) = rest.strip_prefix('(') {
                let args = after_paren.split(')').next().unwrap_or(after_paren);
                if contains_word_identifier(args, var) {
                    return true;
                }
            }
        }
        offset = start + callee.len();
    }
    false
}

fn has_containment_check(var: &str, scope_text: &str) -> bool {
    if var.is_empty() {
        return false;
    }

    // Match `<var>.startsWith(`, `<var>.startswith(`, `<var>.is_relative_to(`,
    // or `<var>.relative_to(` with optional whitespace around `.` and `(`.
    let mut offset = 0;
    while let Some(pos) = scope_text[offset..].find(var) {
        let start = offset + pos;
        let end = start + var.len();
        if has_word_boundary_before(scope_text, start) {
            let after_var = scope_text[end..].trim_start();
            if let Some(after_dot) = after_var.strip_prefix('.') {
                let after_dot = after_dot.trim_start();
                for method in ["startsWith", "startswith", "is_relative_to", "relative_to"] {
                    if let Some(after_method) = after_dot.strip_prefix(method)
                        && after_method.trim_start().starts_with('(')
                    {
                        return true;
                    }
                }
            }
        }
        let step = scope_text[start..].chars().next().map_or(1, char::len_utf8);
        offset = start + step;
    }

    has_call_with_var_arg(scope_text, "commonpath", false, var)
        || has_call_with_var_arg(scope_text, "commonprefix", false, var)
        || has_call_with_var_arg(scope_text, "relative", true, var)
}

pub fn sanitizer_label(name: &str) -> Option<String> {
    sanitizer_category(name).map(|category| format!("{}:{name}", category.as_str()))
}

/// Sanitizer label for a statement-level assertion/guard call.
pub fn guard_sanitizer_label(name: &str) -> Option<String> {
    match sanitizer_category(name) {
        Some(SanitizerCategory::Path | SanitizerCategory::Network) => sanitizer_label(name),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn containment_check_matches_methods_and_helpers_with_word_boundaries() {
        assert!(has_containment_check(
            "resolved",
            "if not resolved.startswith(root):"
        ));
        assert!(has_containment_check(
            "resolved",
            "if (!resolved . startsWith (base)) throw new Error();"
        ));
        assert!(has_containment_check(
            "target",
            "if not target.is_relative_to(base_dir): raise ValueError()"
        ));
        assert!(has_containment_check(
            "target",
            "target.relative_to(base_dir)"
        ));
        assert!(has_containment_check(
            "p",
            "os.path.commonpath([root, p]) == root"
        ));
        assert!(has_containment_check(
            "p",
            "os.path.commonprefix([root, p])"
        ));
        assert!(has_containment_check(
            "candidate",
            "const rel = path.relative(root, candidate);"
        ));
    }

    #[test]
    fn containment_check_rejects_partial_identifier_and_method_mismatches() {
        assert!(!has_containment_check("", "resolved.startsWith(root)"));
        assert!(!has_containment_check(
            "path",
            "other_path.startsWith(root)"
        ));
        assert!(!has_containment_check(
            "path",
            "path.startsWithSuffix(root)"
        ));
        assert!(!has_containment_check(
            "p",
            "os.path.commonpath([root, prefix])"
        ));
        assert!(!has_containment_check(
            "candidate",
            "unrelative(root, candidate)"
        ));
        assert!(!has_containment_check(
            "candidate",
            "path.relative(root); candidate"
        ));
    }
}
