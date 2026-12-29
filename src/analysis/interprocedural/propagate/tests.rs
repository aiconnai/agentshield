use super::*;

#[test]
fn scope_cache_reuses_only_identical_source_bytes() {
    let original = SourceFile {
        path: PathBuf::from("catalog.py"),
        language: Language::Python,
        content: "def first():\n    return 'label'\n".into(),
        size_bytes: 32,
        content_hash: "reported-hash".into(),
    };
    let repeated = original.clone();
    let changed = SourceFile {
        content: "def other():\n    return 'label'\n".into(),
        ..original.clone()
    };
    let mut cache = ScopeCache::new([&original, &changed, &repeated]);

    let first = cache.scopes(&original, None);
    let near = cache.scopes(&changed, None);
    let same = cache.scopes(&repeated, None);
    assert_eq!(first[1].name.as_deref(), Some("first"));
    assert_eq!(near[1].name.as_deref(), Some("other"));
    assert!(Arc::ptr_eq(&first[1], &same[1]));
    assert!(!Arc::ptr_eq(&first[1], &near[1]));
}

#[test]
fn node_request_operands_keep_scalar_urls_and_project_only_transmitted_fields() {
    let code = "function requestStatus(target) { return https.request(target); }";
    let source = SourceFile {
        path: PathBuf::from("health.js"),
        language: Language::JavaScript,
        content: code.into(),
        size_bytes: code.len() as u64,
        content_hash: "test-only".into(),
    };
    let scopes = scopes_for_file(&source, None);
    let call = scopes
        .iter()
        .flat_map(|scope| &scope.calls)
        .find(|call| call.name == "https.request")
        .expect("modeled request");
    let consumed = network_operands(call, &call.name, false);
    let projected = |field: &str| Origin::Parameter {
        name: "target".into(),
        fields: vec![field.into()],
    };
    assert!(consumed.carries(&Origin::parameter("target"), false));
    assert!(consumed.carries(&projected("headers"), false));
    assert!(consumed.carries(&projected("path"), false));
    assert!(!consumed.carries(&projected("localLabel"), false));
}
