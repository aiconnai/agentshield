use super::super::bindings::{identifier, mask_js_non_code};
use super::{Import, Language, Path, PathBuf};
use crate::parser::python::defs::mask_strings_and_comments;

pub(super) fn imports_from_source(language: Language, source: &str) -> Vec<Import> {
    if language == Language::Python {
        let masked = mask_strings_and_comments(source);
        return masked
            .lines()
            .filter_map(|line| line.strip_prefix("from ")?.split_once(" import "))
            .flat_map(|(module, names)| {
                names
                    .trim()
                    .trim_start_matches('(')
                    .trim_end_matches(')')
                    .split(',')
                    .filter_map(move |item| {
                        let mut words = item.split_whitespace();
                        let exported = words.next()?;
                        let local = match (words.next(), words.next()) {
                            (Some("as"), Some(alias)) => alias,
                            _ => exported,
                        };
                        Some(Import {
                            local: local.to_owned(),
                            exported: exported.to_owned(),
                            module: module.to_owned(),
                        })
                    })
            })
            .collect();
    }
    if matches!(language, Language::TypeScript | Language::JavaScript) && source.contains("import ")
    {
        let code = mask_js_non_code(source, true);
        return source
            .lines()
            .zip(code.lines())
            .filter_map(|(line, masked)| masked.starts_with("import ").then_some(line))
            .filter_map(|line| {
                let (clause, expression) = line.strip_prefix("import ")?.rsplit_once(" from ")?;
                let module = expression
                    .trim()
                    .trim_end_matches(';')
                    .trim_matches(['\'', '"']);
                let names = clause.trim().strip_prefix('{')?.strip_suffix('}')?;
                module.starts_with('.').then_some((module, names))
            })
            .flat_map(|(module, names)| {
                names.split(',').filter_map(move |item| {
                    let mut words = item.split_whitespace();
                    let exported = words.next()?;
                    let local = match (words.next(), words.next()) {
                        (Some("as"), Some(alias)) => alias,
                        _ => exported,
                    };
                    Some(Import {
                        local: local.to_owned(),
                        exported: exported.to_owned(),
                        module: module.to_owned(),
                    })
                })
            })
            .collect();
    }
    Vec::new()
}

pub(super) fn python_import_targets(caller: &Path, module: &str, path: &Path, root: &Path) -> bool {
    let relative_depth = module.bytes().take_while(|byte| *byte == b'.').count();
    let module = module.trim_start_matches('.');
    if module.is_empty() || !module.split('.').all(identifier) {
        return false;
    }
    let module: PathBuf = module.split('.').collect();
    if relative_depth > 0 {
        return caller
            .ancestors()
            .nth(relative_depth)
            .is_some_and(|parent| {
                let module = parent.join(module);
                path == module.with_extension("py") || path == module.join("__init__.py")
            });
    }
    let module = root.join(module);
    path == module.with_extension("py") || path == module.join("__init__.py")
}
