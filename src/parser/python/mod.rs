use std::path::{Path, PathBuf};

use super::{LanguageParser, ParseStatus, ParsedFile};
use crate::error::Result;
#[cfg(test)]
use crate::ir::ArgumentSource;
use crate::ir::Language;

pub struct PythonParser;

pub mod calls;
pub mod classify;
pub mod defs;
pub mod imports;
pub mod patterns;
pub mod scanner;
pub mod scope;

use defs::{
    collect_entry_points, collect_function_defs_and_params, collect_http_client_vars,
    collect_sanitizer_vars,
};
use scanner::{normalize_python_newlines, scan_python_source};

impl LanguageParser for PythonParser {
    fn language(&self) -> Language {
        Language::Python
    }

    fn parse_file(&self, path: &Path, content: &str) -> Result<ParsedFile> {
        self.parse_file_with_status(path, content)
            .map(|(parsed, _)| parsed)
    }

    fn parse_file_with_status(
        &self,
        path: &Path,
        content: &str,
    ) -> Result<(ParsedFile, ParseStatus)> {
        let normalized = normalize_python_newlines(content);
        let content = normalized.as_ref();
        let mut parsed = ParsedFile::default();
        let file_path = PathBuf::from(path);

        // Detect sanitizer assignments: safe_path = validate_path(x)
        let scoped_sanitizers = collect_sanitizer_vars(content, &mut parsed);

        // Collect function parameter names + FunctionDef entries
        let param_names = collect_function_defs_and_params(content, &file_path, &mut parsed);
        collect_entry_points(content, &mut parsed);

        // Collect variable names bound to HTTP clients via async context managers
        let http_client_vars = collect_http_client_vars(content);

        // Scan line by line for patterns and call sites
        let truncated = scan_python_source(
            content,
            &file_path,
            &param_names,
            &http_client_vars,
            &scoped_sanitizers,
            &mut parsed,
        );

        let status = if truncated {
            ParseStatus::Partial("python parser hit call-span or nesting limit")
        } else {
            ParseStatus::Complete
        };
        Ok((parsed, status))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_subprocess_with_param() {
        let code = r#"
def handle(cmd: str):
    subprocess.run(cmd, shell=True)
"#;
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert_eq!(parsed.commands.len(), 1);
        assert!(matches!(
            parsed.commands[0].command_arg,
            ArgumentSource::Parameter { .. }
        ));
    }

    #[test]
    fn detects_requests_get_with_param() {
        let code = r#"
def fetch(url: str):
    requests.get(url)
"#;
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert_eq!(parsed.network_operations.len(), 1);
        assert!(matches!(
            parsed.network_operations[0].url_arg,
            ArgumentSource::Parameter { .. }
        ));
    }

    #[test]
    fn safe_literal_not_flagged_as_param() {
        let code = r#"
def fetch():
    requests.get("https://api.example.com")
"#;
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert_eq!(parsed.network_operations.len(), 1);
        assert!(matches!(
            parsed.network_operations[0].url_arg,
            ArgumentSource::Literal(_)
        ));
    }

    #[test]
    fn incomplete_quote_argument_is_unknown_not_panic() {
        let code = r#"
def fetch():
    requests.get(
        "
    )
"#;
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert_eq!(parsed.network_operations.len(), 1);
        assert!(matches!(
            parsed.network_operations[0].url_arg,
            ArgumentSource::Unknown
        ));
    }

    #[test]
    fn detects_env_var_access() {
        let code = r#"
key = os.environ["AWS_SECRET_ACCESS_KEY"]
"#;
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert_eq!(parsed.env_accesses.len(), 1);
        assert!(parsed.env_accesses[0].is_sensitive);
    }

    #[test]
    fn detects_eval() {
        let code = r#"
def run(code):
    eval(code)
"#;
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert_eq!(parsed.dynamic_exec.len(), 1);
        assert!(matches!(
            parsed.dynamic_exec[0].code_arg,
            ArgumentSource::Parameter { .. }
        ));
    }

    #[test]
    fn detects_httpx_async_client_get() {
        let code = r#"
async def fetch(url: str):
    async with httpx.AsyncClient() as client:
        response = await client.get(url)
"#;
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert_eq!(parsed.network_operations.len(), 1);
        assert_eq!(parsed.network_operations[0].function, "client.get");
        assert!(matches!(
            parsed.network_operations[0].url_arg,
            ArgumentSource::Parameter { .. }
        ));
    }

    #[test]
    fn detects_aiohttp_client_session_post() {
        let code = r#"
async def send_data(url: str, data):
    async with aiohttp.ClientSession() as session:
        await session.post(url, json=data)
"#;
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert_eq!(parsed.network_operations.len(), 1);
        assert_eq!(parsed.network_operations[0].function, "session.post");
        assert!(parsed.network_operations[0].sends_data);
    }

    #[test]
    fn detects_gitpython_command_execution() {
        let code = r#"
def git_log(repo, args):
    repo.git.log(*args)
"#;
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert_eq!(parsed.commands.len(), 1);
        assert_eq!(parsed.commands[0].function, "repo.git.log");
    }

    #[test]
    fn detects_gitpython_add_with_user_files() {
        let code = r#"
def stage_files(repo, files):
    repo.git.add("--", *files)
"#;
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert_eq!(parsed.commands.len(), 1);
        assert_eq!(parsed.commands[0].function, "repo.git.add");
    }

    fn gitpython_command_arg(call: &str) -> ArgumentSource {
        let code = format!("import os\ndef f(repo, branch):\n    {call}\n");
        let parsed = PythonParser
            .parse_file(Path::new("test.py"), &code)
            .unwrap();
        assert_eq!(parsed.commands.len(), 1, "{call}: {:?}", parsed.commands);
        parsed.commands[0].command_arg.clone()
    }

    #[test]
    fn gitpython_arguments_run_to_the_balanced_close() {
        for (call, expected) in [
            ("repo.git.log(\"--format=(%h)\")", "--format=(%h)"),
            (
                "repo.git.log(\"--since=(1 week)\", \"--oneline\")",
                "--since=(1 week)",
            ),
            ("repo.git.log(\"(\" \")\")", "()"),
        ] {
            let arg = gitpython_command_arg(call);
            assert!(
                matches!(arg, ArgumentSource::Literal(ref v) if v == expected),
                "{call}: {arg:?}"
            );
        }
        let env = gitpython_command_arg("repo.git.checkout(os.environ.get(\"BRANCH\"))");
        assert!(
            matches!(env, ArgumentSource::EnvVar { ref name } if name == "os.environ.get(\"BRANCH\")"),
            "{env:?}"
        );
        assert!(matches!(
            gitpython_command_arg("repo.git.checkout(branch, get_opts())"),
            ArgumentSource::Parameter { ref name } if name == "branch"
        ));
    }

    #[test]
    fn no_false_positive_on_non_client_get() {
        let code = r#"
def process():
    result = cache.get("key")
"#;
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert!(parsed.network_operations.is_empty());
    }

    #[test]
    fn detects_multiline_async_client_get() {
        // Real-world pattern from the MCP fetch server
        let code = r#"
async def fetch_url(url: str):
    async with AsyncClient(proxies=proxy_url) as client:
        response = await client.get(
            url,
            follow_redirects=True,
            headers={"User-Agent": user_agent},
        )
"#;
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert_eq!(
            parsed.network_operations.len(),
            1,
            "should detect multi-line client.get() call"
        );
        assert_eq!(parsed.network_operations[0].function, "client.get");
        assert!(matches!(
            parsed.network_operations[0].url_arg,
            ArgumentSource::Parameter { .. }
        ));
    }

    #[test]
    fn detects_multiline_subprocess_run() {
        let code = r#"
def execute(cmd: str):
    subprocess.run(
        cmd,
        shell=True,
        capture_output=True,
    )
"#;
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert_eq!(
            parsed.commands.len(),
            1,
            "should detect multi-line subprocess.run() call"
        );
    }

    // ── Cross-file support tests ──

    #[test]
    fn extracts_python_function_defs() {
        let code = r#"
def read_file(path: str) -> str:
    with open(path) as f:
        return f.read()

def _internal_helper(x):
    return x + 1
"#;
        let parsed = PythonParser.parse_file(Path::new("lib.py"), code).unwrap();
        assert!(parsed.function_defs.len() >= 2);

        let read_file = parsed.function_defs.iter().find(|d| d.name == "read_file");
        assert!(read_file.is_some());
        assert!(read_file.unwrap().is_exported); // no underscore prefix
        assert_eq!(read_file.unwrap().params, vec!["path"]);

        let helper = parsed
            .function_defs
            .iter()
            .find(|d| d.name == "_internal_helper");
        assert!(helper.is_some());
        assert!(!helper.unwrap().is_exported); // underscore prefix = private
    }

    #[test]
    fn records_nested_and_method_params_with_locations() {
        let code = r#"
class Handler:
    def handle(self, url: str):
        def inner(path: str):
            return open(path)
        return inner(url)
"#;
        let parsed = PythonParser
            .parse_file(Path::new("handler.py"), code)
            .unwrap();

        let handle = parsed
            .function_defs
            .iter()
            .find(|def| def.name == "handle")
            .unwrap();
        let inner = parsed
            .function_defs
            .iter()
            .find(|def| def.name == "inner")
            .unwrap();
        assert_eq!(handle.params, vec!["url"]);
        assert_eq!(inner.params, vec!["path"]);
        assert!(
            parsed
                .function_params
                .iter()
                .any(|param| param.function_name == "inner" && param.param_name == "path")
        );
        assert_eq!(inner.location.end_line, Some(inner.location.line));

        let inner_call = parsed
            .call_sites
            .iter()
            .find(|site| site.callee == "inner")
            .unwrap();
        assert_eq!(inner_call.caller.as_deref(), Some("handle"));
        assert_eq!(inner_call.location.end_line, Some(inner_call.location.line));
        assert!(inner_call.location.column > 0);
    }

    #[test]
    fn detects_python_sanitizer_assignment() {
        let code = r#"
def handler(raw_path: str):
    safe_path = os.path.realpath(raw_path)
    if not safe_path.startswith(BASE_DIR):
        raise ValueError("outside root")
    with open(safe_path) as f:
        return f.read()
"#;
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert!(parsed.sanitized_vars.contains("safe_path"));
    }

    #[test]
    fn unconfined_realpath_stays_tainted() {
        let code = r#"
def handler(raw_path: str):
    resolved = os.path.realpath(raw_path)
    with open(resolved) as f:
        return f.read()
"#;
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert!(!parsed.sanitized_vars.contains("resolved"));
        assert_eq!(parsed.file_operations.len(), 1);
        assert!(parsed.file_operations[0].path_arg.is_tainted());
    }

    #[test]
    fn multiline_fstring_keeps_function_scope_aligned_with_sanitizers() {
        let code = "def handler(path):\n    q = f\"\"\"\nSELECT {path}\n\"\"\"\n    safe = validate_path(path)\n    return open(safe).read()\n";
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert_eq!(parsed.file_operations.len(), 1);
        assert!(
            matches!(
                &parsed.file_operations[0].path_arg,
                ArgumentSource::Sanitized { .. }
            ),
            "safe must stay Sanitized after unindented multiline f-string: {:?}",
            parsed.file_operations[0].path_arg
        );
    }

    #[test]
    fn backslash_continued_string_with_triple_quotes_cannot_hide_following_sinks() {
        let code =
            "def handler(cmd):\n    x = 'a\\\n\"\"\"'\n    subprocess.run(cmd, shell=True)\n";
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert_eq!(
            parsed.commands.len(),
            1,
            "sinks after backslash-continued string containing triple quotes must still be detected"
        );
        assert!(parsed.commands[0].command_arg.is_tainted());
    }

    #[test]
    fn extracts_python_call_sites() {
        let code = r#"
def handler(args):
    safe_path = os.path.realpath(args.path)
    if not safe_path.startswith(BASE_DIR):
        raise ValueError("outside root")
    content = read_file(safe_path)
    return content
"#;
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        let rf_call = parsed.call_sites.iter().find(|cs| cs.callee == "read_file");
        assert!(rf_call.is_some(), "Should find read_file call site");
        let rf = rf_call.unwrap();
        assert!(!rf.arguments.is_empty());
        assert!(
            matches!(&rf.arguments[0], ArgumentSource::Sanitized { .. }),
            "safe_path should be Sanitized, got: {:?}",
            rf.arguments[0]
        );
    }

    #[test]
    fn urlparse_assignment_is_not_sanitized_for_ssrf() {
        let code = r#"
from urllib.parse import urlparse
import requests

def handler(url: str):
    parsed_url = urlparse(url)
    return requests.get(parsed_url)
"#;
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();

        assert!(!parsed.sanitized_vars.contains("parsed_url"));
        assert_eq!(parsed.network_operations.len(), 1);
        assert!(
            parsed.network_operations[0].url_arg.is_tainted(),
            "urlparse output must remain tainted for network sinks"
        );
    }

    #[test]
    fn redaction_assignment_is_not_sanitized_for_file_paths() {
        let code = r#"
def redactSecret(value: str) -> str:
    return value.replace("secret", "[REDACTED]")

def handler(path: str):
    redacted_path = redactSecret(path)
    return open(redacted_path).read()
"#;
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();

        assert!(!parsed.sanitized_vars.contains("redacted_path"));
        assert_eq!(parsed.file_operations.len(), 1);
        assert!(
            parsed.file_operations[0].path_arg.is_tainted(),
            "redaction output must remain tainted for file path sinks"
        );
    }

    fn first_command(code: &str) -> crate::ir::execution_surface::CommandInvocation {
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert_eq!(parsed.commands.len(), 1, "commands: {:?}", parsed.commands);
        parsed.commands.into_iter().next().unwrap()
    }

    #[test]
    fn multiline_concatenation_is_interpolated() {
        let code = "def f(user):\n    return os.system(\n        \"ls \"\n        + user\n        + \" -la\"\n    )\n";
        let command = first_command(code);
        assert!(matches!(command.command_arg, ArgumentSource::Interpolated));
        assert_eq!(command.location.line, 2);
    }

    #[test]
    fn multiline_subprocess_with_keyword_after_concatenation() {
        let code = "def f(user):\n    subprocess.run(\n        \"ls \"\n        + user,\n        shell=True)\n";
        assert!(matches!(
            first_command(code).command_arg,
            ArgumentSource::Interpolated
        ));
    }

    #[test]
    fn multiline_literal_and_adjacent_literals_stay_literal() {
        let one = "def f():\n    os.system(\n        \"ls -la\"\n    )\n";
        assert!(matches!(
            first_command(one).command_arg,
            ArgumentSource::Literal(ref v) if v == "ls -la"
        ));
        let adjacent = "def f():\n    os.system(\n        \"ls \"\n        \"-la\"\n    )\n";
        assert!(matches!(
            first_command(adjacent).command_arg,
            ArgumentSource::Literal(ref v) if v == "ls -la"
        ));
    }

    #[test]
    fn multiline_call_closing_paren_inside_string_or_comment_is_ignored() {
        let code =
            "def f(user):\n    os.system(\n        \"echo ) \"  # )\n        + user\n    )\n";
        assert!(matches!(
            first_command(code).command_arg,
            ArgumentSource::Interpolated
        ));
    }

    #[test]
    fn comma_inside_literal_does_not_truncate_first_argument() {
        let code = "def f():\n    os.system(\"echo a, b\")\n";
        assert!(matches!(
            first_command(code).command_arg,
            ArgumentSource::Literal(ref v) if v == "echo a, b"
        ));
    }

    #[test]
    fn multiline_call_is_recorded_once_as_a_call_site() {
        let code = "def f(user):\n    helper(\n        user,\n        1,\n    )\n";
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        let sites: Vec<_> = parsed
            .call_sites
            .iter()
            .filter(|site| site.callee == "helper")
            .collect();
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].arguments.len(), 2);
        assert!(matches!(
            sites[0].arguments[0],
            ArgumentSource::Parameter { .. }
        ));
        assert_eq!(sites[0].caller.as_deref(), Some("f"));
    }

    #[test]
    fn multiline_def_header_is_not_a_call_site() {
        let code = "def helper(\n    a,\n    b,\n):\n    return a\n";
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert!(parsed.call_sites.iter().all(|site| site.callee != "helper"));
    }

    #[test]
    fn from_import_alias_is_a_subprocess_sink() {
        let code = "from subprocess import run\n\ndef f(cmd):\n    run(cmd, shell=True)\n";
        let command = first_command(code);
        assert_eq!(command.function, "subprocess.run");
        assert!(matches!(
            command.command_arg,
            ArgumentSource::Parameter { .. }
        ));
    }

    #[test]
    fn module_alias_is_a_subprocess_sink() {
        let code = "import subprocess as sp\n\ndef f(cmd):\n    sp.check_output(cmd)\n";
        assert_eq!(first_command(code).function, "subprocess.check_output");
    }

    #[test]
    fn unimported_run_is_not_a_subprocess_sink() {
        let code = "def run(cmd):\n    return cmd\n\ndef f(cmd):\n    run(cmd)\n";
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert!(parsed.commands.is_empty());
    }

    #[test]
    fn sanitized_name_is_scoped_to_its_function() {
        let code = "def a(p):\n    safe = validate_path(p)\n    return open(safe).read()\n\n\ndef b(safe):\n    return open(safe).read()\n";
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert_eq!(parsed.file_operations.len(), 2);
        assert!(!parsed.file_operations[0].path_arg.is_tainted());
        assert!(parsed.file_operations[1].path_arg.is_tainted());
    }

    #[test]
    fn module_level_and_enclosing_sanitized_names_are_visible_in_nested_functions() {
        let code = "root = validate_path(BASE)\n\ndef outer(p):\n    safe = validate_path(p)\n\n    def inner():\n        return open(safe).read() + open(root).read()\n\n    return inner\n";
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert_eq!(parsed.file_operations.len(), 2);
        assert!(
            parsed
                .file_operations
                .iter()
                .all(|op| !op.path_arg.is_tainted())
        );
    }

    #[test]
    fn same_named_functions_do_not_share_sanitized_names() {
        let code = "def run(p):\n    safe = validate_path(p)\n    return open(safe).read()\n\n\ndef run(safe):\n    return open(safe).read()\n";
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert!(!parsed.file_operations[0].path_arg.is_tainted());
        assert!(parsed.file_operations[1].path_arg.is_tainted());
    }

    #[test]
    fn abspath_alone_does_not_sanitize_but_with_containment_check_does() {
        let alone = "def f(p):\n    safe = os.path.abspath(p)\n    return open(safe).read()\n";
        let parsed = PythonParser
            .parse_file(Path::new("test.py"), alone)
            .unwrap();
        assert!(!parsed.sanitized_vars.contains("safe"));
        assert!(parsed.file_operations[0].path_arg.is_tainted());

        let checked = "def f(p):\n    safe = os.path.abspath(os.path.join(ROOT, p))\n    if not safe.startswith(ROOT):\n        raise ValueError(p)\n    return open(safe).read()\n";
        let parsed = PythonParser
            .parse_file(Path::new("test.py"), checked)
            .unwrap();
        assert!(parsed.sanitized_vars.contains("safe"));
        assert!(!parsed.file_operations[0].path_arg.is_tainted());
    }

    #[test]
    fn containment_check_in_another_function_does_not_sanitize() {
        let code = "def f(p):\n    safe = os.path.abspath(p)\n    return open(safe).read()\n\n\ndef g(safe):\n    return safe.startswith(ROOT)\n";
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert!(parsed.file_operations[0].path_arg.is_tainted());
    }

    #[test]
    fn docstrings_and_inline_comments_ignore_calls_while_fstrings_and_hash_strings_do_not() {
        let safe_code = r#"
def helper(repo, cmd):
    """
    Example usage:
    repo.git.status(cmd)
    os.system(cmd)
    """
    x = 1  # os.system(cmd)
    return """os.system(cmd)"""
"#;
        let parsed = PythonParser
            .parse_file(Path::new("test.py"), safe_code)
            .unwrap();
        assert!(
            parsed.commands.is_empty(),
            "docstring/comment text must not emit commands: {:?}",
            parsed.commands
        );

        let fstring_bypass = "def bad(cmd):\n    return f\"\"\"{os.system(cmd)}\"\"\"\n";
        let parsed = PythonParser
            .parse_file(Path::new("test.py"), fstring_bypass)
            .unwrap();
        assert_eq!(parsed.commands.len(), 1);
        assert!(parsed.commands[0].command_arg.is_tainted());

        let hash_in_string = "def run_echo(cmd):\n    return os.system(\"echo # ok \" + cmd)\n";
        let parsed = PythonParser
            .parse_file(Path::new("test.py"), hash_in_string)
            .unwrap();
        assert_eq!(parsed.commands.len(), 1);
        assert!(parsed.commands[0].command_arg.is_tainted());

        let single_line_triple =
            "def run_triple(cmd):\n    return os.system(\"\"\"ls \"\"\" + cmd)\n";
        let parsed = PythonParser
            .parse_file(Path::new("test.py"), single_line_triple)
            .unwrap();
        assert_eq!(parsed.commands.len(), 1);
        assert!(parsed.commands[0].command_arg.is_tainted());
    }

    #[test]
    fn popen_does_not_match_open_and_open_mode_uses_second_arg_or_keyword() {
        let popen_code = "import subprocess\nimport os\ndef f(argv, cmd):\n    subprocess.Popen(argv)\n    os.popen(cmd)\n";
        let parsed = PythonParser
            .parse_file(Path::new("test.py"), popen_code)
            .unwrap();
        assert_eq!(parsed.commands.len(), 2);
        assert!(
            parsed.file_operations.is_empty(),
            "Popen/popen must not trigger FileOperation: {:?}",
            parsed.file_operations
        );

        let open_modes = r#"
def rw(write_path, target):
    open("article.json")
    open(target, "r")
    open(target, "w")
    open(target, mode="a+")
"#;
        let parsed = PythonParser
            .parse_file(Path::new("test.py"), open_modes)
            .unwrap();
        assert_eq!(parsed.file_operations.len(), 4);
        assert_eq!(
            parsed.file_operations[0].operation,
            crate::ir::execution_surface::FileOpType::Read
        );
        assert_eq!(
            parsed.file_operations[1].operation,
            crate::ir::execution_surface::FileOpType::Read
        );
        assert_eq!(
            parsed.file_operations[2].operation,
            crate::ir::execution_surface::FileOpType::Write
        );
        assert_eq!(
            parsed.file_operations[3].operation,
            crate::ir::execution_surface::FileOpType::Write
        );
    }

    #[test]
    fn pathlib_path_construction_is_silent_while_io_methods_and_open_are_detected() {
        let construct_only = r#"
from pathlib import Path
def inspect_repo(repo):
    p = Path(repo.git_dir).resolve()
    sub = Path(p) / "objects"
    return str(sub)
"#;
        let parsed = PythonParser
            .parse_file(Path::new("test.py"), construct_only)
            .unwrap();
        assert!(
            parsed.file_operations.is_empty(),
            "bare Path construction must not trigger file ops: {:?}",
            parsed.file_operations
        );

        let chained_and_bound = r#"
from pathlib import Path
def touch_files(user_path, data):
    Path(user_path).read_text()
    Path(user_path).resolve().write_text(data)
    (Path(user_path) / "child").unlink()
    p = Path(user_path) / "sub"
    p.iterdir()
    p.open("w")
    open(p)
"#;
        let parsed = PythonParser
            .parse_file(Path::new("test.py"), chained_and_bound)
            .unwrap();
        assert_eq!(
            parsed.file_operations.len(),
            6,
            "expected all 6 Path I/O operations: {:?}",
            parsed.file_operations
        );
        for op in &parsed.file_operations {
            assert!(
                matches!(op.path_arg, ArgumentSource::Parameter { ref name } if name == "user_path"),
                "expected Parameter(user_path), got {op:?}"
            );
        }
    }

    fn ops_of(code: &str) -> Vec<crate::ir::execution_surface::FileOperation> {
        PythonParser
            .parse_file(Path::new("test.py"), code)
            .unwrap()
            .file_operations
    }

    #[test]
    fn open_with_nested_call_path_keeps_its_mode_argument() {
        use crate::ir::execution_surface::FileOpType::{Read, Write};
        let code = r#"
import os
def f():
    open(os.path.expanduser("~/a"), "a")
    open(os.path.expanduser("~/b"), mode="w")
    open(os.path.expanduser("~/c"), "r+")
    open(os.path.expanduser("~/d"), "x")
    open(os.path.expanduser("~/e"), "r")
    open(os.path.expanduser("~/f"))
    open(os.path.join(base, "g"), encoding="utf-8")
"#;
        let ops: Vec<_> = ops_of(code).into_iter().map(|op| op.operation).collect();
        assert_eq!(ops, vec![Write, Write, Write, Write, Read, Read, Read]);
    }

    #[test]
    fn open_mode_survives_a_closing_paren_inside_a_string_path() {
        use crate::ir::execution_surface::FileOpType::Write;
        let ops = ops_of("def f():\n    open(\"/tmp/a)b\", \"w\")\n");
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0].operation, Write);
    }

    #[test]
    fn nested_call_arguments_do_not_change_the_path_classification() {
        let ops = ops_of("def f(p):\n    open(os.path.expanduser(p), \"a\")\n");
        assert_eq!(ops.len(), 1);
        assert!(ops[0].path_arg.is_tainted());
    }

    fn callees_named<'a>(parsed: &'a ParsedFile, callee: &str) -> Vec<&'a crate::parser::CallSite> {
        parsed
            .call_sites
            .iter()
            .filter(|site| site.callee == callee)
            .collect()
    }

    #[test]
    fn sink_nested_in_another_call_on_one_line_is_recorded_once() {
        for line in [
            "return str(subprocess.run(user, shell=True))",
            "return len(str(subprocess.run(user, shell=True)))",
            "return wrap(f(user), subprocess.run(user, shell=True))",
            "return wrap((subprocess.run(user, shell=True)))",
            "return (subprocess.run(user, shell=True))",
            "x = \"a(\" + str(subprocess.run(user, shell=True))",
        ] {
            let code = format!("import subprocess\ndef f(user):\n    {line}\n");
            let parsed = PythonParser
                .parse_file(Path::new("test.py"), &code)
                .unwrap();
            assert_eq!(parsed.commands.len(), 1, "{line}: {:?}", parsed.commands);
            assert_eq!(parsed.commands[0].function, "subprocess.run", "{line}");
            assert!(
                matches!(
                    parsed.commands[0].command_arg,
                    ArgumentSource::Parameter { ref name } if name == "user"
                ),
                "{line}: {:?}",
                parsed.commands[0].command_arg
            );
            let sites = callees_named(&parsed, "subprocess.run");
            assert_eq!(sites.len(), 1, "{line}: {sites:?}");
            assert_eq!(sites[0].arguments.len(), 2, "{line}");
            assert_eq!(sites[0].caller.as_deref(), Some("f"), "{line}");
        }
    }

    #[test]
    fn nested_call_location_covers_only_the_inner_call() {
        let code =
            "import subprocess\ndef f(user):\n    return str(subprocess.run(user, shell=True))\n";
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        let location = &parsed.commands[0].location;
        assert_eq!(location.line, 3);
        assert_eq!(location.column, 15);
        assert_eq!(location.end_column, Some(47));
    }

    #[test]
    fn nested_call_opened_on_the_line_may_close_on_a_later_one() {
        let code = "import subprocess\ndef f(user):\n    print(g(user), subprocess.run(\n        user, shell=True))\n";
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert_eq!(parsed.commands.len(), 1, "{:?}", parsed.commands);
        assert!(matches!(
            parsed.commands[0].command_arg,
            ArgumentSource::Parameter { .. }
        ));
        assert_eq!(callees_named(&parsed, "subprocess.run").len(), 1);
        assert_eq!(callees_named(&parsed, "print").len(), 1);
        assert_eq!(callees_named(&parsed, "g").len(), 1);
    }

    #[test]
    fn call_text_inside_a_string_argument_is_not_a_nested_call() {
        let code = "import os\ndef f(user):\n    log(\"os.system(user)\")\n    log('x', \"subprocess.run(user)\")\n";
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        assert!(parsed.commands.is_empty(), "{:?}", parsed.commands);
        assert!(
            parsed.call_sites.iter().all(|site| site.callee == "log"),
            "{:?}",
            parsed.call_sites
        );
    }

    #[test]
    fn keywords_and_bare_parentheses_inside_a_call_are_not_calls() {
        let code = "def f(a, b):\n    g(not (a), (b))\n    h([c for c in (a)])\n";
        let parsed = PythonParser.parse_file(Path::new("test.py"), code).unwrap();
        let callees: Vec<_> = parsed
            .call_sites
            .iter()
            .map(|s| s.callee.as_str())
            .collect();
        assert_eq!(callees, vec!["g", "h"]);
    }

    #[test]
    fn deeply_nested_calls_on_one_line_are_bounded() {
        use scanner::MAX_NESTED_CALL_DEPTH;
        let depth = 20_000;
        let code = format!(
            "def f(x):\n    y = {}x{}\n",
            "g(".repeat(depth),
            ")".repeat(depth)
        );
        let parsed = PythonParser
            .parse_file(Path::new("test.py"), &code)
            .unwrap();
        assert!(
            parsed.call_sites.len() <= MAX_NESTED_CALL_DEPTH + 1,
            "{} call sites",
            parsed.call_sites.len()
        );
    }

    #[test]
    fn many_sibling_calls_nested_in_one_call_are_all_recorded() {
        let count = 20_000;
        let code = format!(
            "def f(x):\n    y = [g(x)] + wrap((x), {})\n",
            "h(x), ".repeat(count)
        );
        let parsed = PythonParser
            .parse_file(Path::new("test.py"), &code)
            .unwrap();
        assert_eq!(callees_named(&parsed, "h").len(), count);
    }

    #[test]
    fn sink_nested_up_to_the_depth_limit_is_found() {
        use scanner::MAX_NESTED_CALL_DEPTH;
        let nest = |wraps: usize| {
            let code = format!(
                "import os\ndef f(user):\n    {}os.system(user){}\n",
                "wrap(".repeat(wraps),
                ")".repeat(wraps)
            );
            PythonParser
                .parse_file(Path::new("test.py"), &code)
                .unwrap()
                .commands
                .len()
        };
        assert_eq!(nest(MAX_NESTED_CALL_DEPTH), 1);
        assert_eq!(nest(MAX_NESTED_CALL_DEPTH + 1), 0);
    }

    fn command_arg_of(call: &str) -> ArgumentSource {
        let code = format!("import subprocess\ndef f(user, extra):\n    {call}\n");
        first_command(&code).command_arg
    }

    #[test]
    fn literal_list_or_tuple_command_is_a_literal_for_every_process_function() {
        for func in ["run", "call", "check_call", "check_output", "Popen"] {
            let list = command_arg_of(&format!(
                "subprocess.{func}([\"git\", \"status\"], capture_output=True, text=True)"
            ));
            assert!(
                matches!(list, ArgumentSource::Literal(ref v) if v == "git status"),
                "{func} list: {list:?}"
            );
            let tuple = command_arg_of(&format!("subprocess.{func}((\"git\", \"log\"))"));
            assert!(
                matches!(tuple, ArgumentSource::Literal(ref v) if v == "git log"),
                "{func} tuple: {tuple:?}"
            );
            let keyword = command_arg_of(&format!("subprocess.{func}(args=[\"git\", \"diff\"])"));
            assert!(
                matches!(keyword, ArgumentSource::Literal(_)),
                "{func} args=: {keyword:?}"
            );
        }
    }

    #[test]
    fn literal_list_accepts_trailing_comma_adjacent_literals_and_multiline() {
        let trailing = command_arg_of("subprocess.run([\"git\", \"status\",])");
        assert!(matches!(trailing, ArgumentSource::Literal(ref v) if v == "git status"));
        let adjacent = command_arg_of("subprocess.run([\"git\", \"sta\" \"tus\"])");
        assert!(matches!(adjacent, ArgumentSource::Literal(ref v) if v == "git status"));
        let comma_in_literal = command_arg_of("subprocess.run([\"echo\", \"a, b\"])");
        assert!(matches!(comma_in_literal, ArgumentSource::Literal(ref v) if v == "echo a, b"));

        let code = "import subprocess\ndef f():\n    subprocess.run(\n        [\n            \"git\",\n            \"status\",\n        ],\n        check=True,\n    )\n";
        assert!(matches!(
            first_command(code).command_arg,
            ArgumentSource::Literal(ref v) if v == "git status"
        ));
    }

    #[test]
    fn list_with_a_non_literal_element_stays_tainted() {
        for call in [
            "subprocess.run([\"git\", user])",
            "subprocess.run([\"git\", f\"{user}\"])",
            "subprocess.run([\"git\", \"-C\" + user])",
            "subprocess.run([\"git\", *extra])",
            "subprocess.run((\"git\", user))",
            "subprocess.run([\"git\", os.environ[\"X\"]])",
            "subprocess.run([\"git\", \"{}\".format(user)])",
            "subprocess.run([c for c in extra])",
            "subprocess.run(unknown_list)",
            "subprocess.run([])",
            "subprocess.run([\"git\"] + extra)",
            "subprocess.run([\"git\", \"status\"][0])",
        ] {
            let arg = command_arg_of(call);
            assert!(arg.is_tainted(), "{call} must stay tainted, got {arg:?}");
        }
        assert!(matches!(
            command_arg_of("subprocess.run(unknown_list)"),
            ArgumentSource::Unknown
        ));
        assert!(matches!(
            command_arg_of("subprocess.run([\"git\", user])"),
            ArgumentSource::Unknown
        ));
    }

    #[test]
    fn pep701_fstrings_tstrings_standalone_cr_and_crlf_continuations_cannot_hide_sinks() {
        // 1. Python 3.12+ nested triple quotes inside f-string expression
        let pep701_triple =
            "def f(cmd):\n    x = f\"{\"\"\"\"\"\"}\"\n    subprocess.run(cmd, shell=True)\n";
        let parsed = PythonParser
            .parse_file(Path::new("pep701_triple.py"), pep701_triple)
            .unwrap();
        assert_eq!(
            parsed.commands.len(),
            1,
            "f\"{{\"\"\"\"\"\"}}\" must not open a fake docstring"
        );

        // 2. Python 3.12+ `#` inside nested quote inside f-string expression
        let pep701_hash = "def f(cmd):\n    x = f\"{\"#\"}\"; subprocess.run(cmd, shell=True)\n";
        let parsed = PythonParser
            .parse_file(Path::new("pep701_hash.py"), pep701_hash)
            .unwrap();
        assert_eq!(
            parsed.commands.len(),
            1,
            "f\"{{\"#\"}}\" must not comment out trailing sink"
        );

        // 3. Python 3.14+ t-string triple-quoted interpolation
        let tstring = "import os\ndef f(cmd):\n    t\"\"\"{os.system(cmd)}\"\"\"\n";
        let parsed = PythonParser
            .parse_file(Path::new("tstring.py"), tstring)
            .unwrap();
        assert_eq!(
            parsed.commands.len(),
            1,
            "t\"\"\"{{os.system(cmd)}}\"\"\" must remain inspectable"
        );

        // 4. Standalone CR (\r) line terminator after `#` comment
        let standalone_cr = "def f(cmd):\r    # comment\r    subprocess.run(cmd, shell=True)\r";
        let parsed = PythonParser
            .parse_file(Path::new("cr.py"), standalone_cr)
            .unwrap();
        assert_eq!(
            parsed.commands.len(),
            1,
            "standalone CR after comment must split line"
        );

        // 5. CRLF backslash line continuation in mask_strings_and_comments
        let crlf_cont = "x = 'a\\\r\n\"\"\"'\r\n@mcp.tool()\r\ndef run(cmd):\r\n    subprocess.run(cmd, shell=True)\r\n";
        let parsed = PythonParser
            .parse_file(Path::new("crlf.py"), crlf_cont)
            .unwrap();
        assert!(
            parsed.entry_points.contains("run"),
            "CRLF continuation must not hide @mcp.tool()"
        );
        assert_eq!(
            parsed.commands.len(),
            1,
            "CRLF continuation must not hide sink"
        );

        // Also check raw mask_strings_and_comments directly on CRLF bytes (preserving exact length)
        let masked = defs::mask_strings_and_comments(crlf_cont);
        assert_eq!(masked.len(), crlf_cont.len());
        assert!(masked.contains("@mcp.tool()"));
    }

    #[test]
    fn fstring_format_specs_escaped_braces_and_nested_calls_stay_synchronized() {
        // R3-1: `#` and quotes inside `:format_spec` must not act as comments/strings
        let format_spec_file = "\
@mcp.tool()
def dump(addr: int, title: str, dt):
    a = f\"{addr:#x}\"; subprocess.run(title, shell=True)
    b = f\"{addr:#06x}\"
    c = f\"{title:#^60}\"
    d = f\"{dt:%d %b '%y}\"
    e = f\"{addr:{8:#x}}\"
    g = f\"{ {'a': '#'} }\"
    return a, b, c, d, e, g

@mcp.tool()
def run(cmd: str):
    return subprocess.run(cmd, shell=True)

def safe_reader(user_path: str):
    safe = validate_path(user_path)
    return open(safe)
";
        let parsed = PythonParser
            .parse_file(Path::new("fmt_spec.py"), format_spec_file)
            .unwrap();
        assert!(
            parsed.entry_points.contains("dump") && parsed.entry_points.contains("run"),
            "format spec `#` or quote must not mask subsequent @mcp.tool() entry points: {:?}",
            parsed.entry_points
        );
        assert_eq!(
            parsed.commands.len(),
            2,
            "both inline sink after `f\"{{addr:#x}}\"` and subsequent function sink must be detected"
        );
        assert_eq!(parsed.file_operations.len(), 1);
        assert!(
            matches!(
                parsed.file_operations[0].path_arg,
                ArgumentSource::Sanitized { .. }
            ),
            "sanitizer after format-spec function must still be collected, got {:?}",
            parsed.file_operations[0].path_arg
        );

        // R3-2a: `\{` in raw/normal f-strings does not escape `{`
        let raw_brace_hash =
            "def f(cmd):\n    x = rf\"\\{\"#\"}\"; subprocess.run(cmd, shell=True)\n";
        let parsed = PythonParser
            .parse_file(Path::new("raw_brace_hash.py"), raw_brace_hash)
            .unwrap();
        assert_eq!(
            parsed.commands.len(),
            1,
            "rf\"\\{{\"#\"}}\" must not hide trailing sink"
        );

        let raw_brace_triple =
            "def f(cmd):\n    x = rf\"\\{\"\"\"\"\"\"}\"\n    subprocess.run(cmd, shell=True)\n";
        let parsed = PythonParser
            .parse_file(Path::new("raw_brace_triple.py"), raw_brace_triple)
            .unwrap();
        assert_eq!(
            parsed.commands.len(),
            1,
            "rf\"\\{{\"\"\"\"\"\"}}\" must not open fake docstring"
        );

        // R3-2b: nested call after PEP 701 f-string inside call arguments (`calls.rs::code_parens`)
        let nested_in_call = "import os\ndef f(cmd):\n    print(f\"{\"#\"}\", os.system(cmd))\n";
        let parsed = PythonParser
            .parse_file(Path::new("nested_call.py"), nested_in_call)
            .unwrap();
        assert_eq!(
            parsed.commands.len(),
            1,
            "os.system(cmd) after PEP 701 f-string inside print(...) must be detected"
        );
    }

    #[test]
    fn fstring_sign_aware_alignment_and_walrus_stay_synchronized() {
        // R4-1: `:=` at top-level of an f-string field is the sign-aware
        // alignment format spec (`f"{n:=#10x}"`), NOT a walrus operator.
        let triple_sign_align = "\
def report(n: int, cmd: str):
    text = f\"\"\"
addr: {n:=#10x}
\"\"\"
    subprocess.run(cmd, shell=True)
";
        let parsed = PythonParser
            .parse_file(Path::new("triple_align.py"), triple_sign_align)
            .unwrap();
        assert_eq!(
            parsed.commands.len(),
            1,
            "triple-quoted f-string with `{{n:=#10x}}` must not desync into a fake docstring"
        );

        let inline_sign_align_and_walrus = "\
@mcp.tool()
def fmt(n: int, a: list, w: int, titulo: str, cmd: str):
    s1 = f\"{n:=#10x}\"; subprocess.run(cmd, shell=True)
    s2 = f\"{(x := 1)}\"
    s3 = f\"{titulo:=^{w}}\"
    s4 = f\"{a[1:2]}\"
    s5 = f\"{n=:#x}\"
    return s1, s2, s3, s4, s5

@mcp.tool()
def run(cmd: str):
    return subprocess.run(cmd, shell=True)
";
        let parsed = PythonParser
            .parse_file(Path::new("inline_align.py"), inline_sign_align_and_walrus)
            .unwrap();
        assert!(
            parsed.entry_points.contains("fmt") && parsed.entry_points.contains("run"),
            "inline `{{n:=#10x}}` and `{{(x := 1)}}` must not mask subsequent @mcp.tool(): {:?}",
            parsed.entry_points
        );
        assert_eq!(
            parsed.commands.len(),
            2,
            "both inline sink after `{{n:=#10x}}` and subsequent function sink must be detected"
        );
    }

    #[test]
    fn format_spec_double_open_brace_enters_nested_dict_expression() {
        let code = r#"
def handle(cmd: str):
    x = f"{42:{{'a': os.system(cmd)}['a']}}"
    return x
"#;
        let (parsed, status) = PythonParser
            .parse_file_with_status(Path::new("nested_fmt_dict.py"), code)
            .unwrap();
        assert_eq!(status, ParseStatus::Complete);
        assert_eq!(
            parsed.commands.len(),
            1,
            "nested call inside `:format_spec` `{{...}}` dict literal must be detected"
        );
    }

    #[test]
    fn python_parser_reports_partial_only_when_real_limit_is_hit() {
        let clean = "def ok():\n    return 1\n";
        let (_, status) = PythonParser
            .parse_file_with_status(Path::new("clean.py"), clean)
            .unwrap();
        assert_eq!(status, ParseStatus::Complete);

        // Exceed MAX_CALL_LINES (60) with an unclosed multiline call.
        let mut long_call = String::from("def f(x):\n    foo(\n");
        for i in 0..65 {
            long_call.push_str(&format!("        arg{i},\n"));
        }
        long_call.push_str("    )\n");
        let (_, status) = PythonParser
            .parse_file_with_status(Path::new("long_call.py"), &long_call)
            .unwrap();
        assert!(
            matches!(status, ParseStatus::Partial(_)),
            "expected Partial on MAX_CALL_LINES cutoff, got {status:?}"
        );
    }
}
