use ansible_forge::client_helper::AKEYLESS_CLIENT_PY;
use ansible_forge::module_gen::{generate_data_source_module, generate_resource_module};
use iac_forge::testing::noop;

const PROVIDER: &str = "acme";
const NAMESPACE: &str = "pleme";
const AUTHOR: &str = "drzzln";

fn section<'a>(module: &'a str, start: &str, end: &str) -> &'a str {
    let from = module.find(start).unwrap_or_else(|| panic!("{start} missing in:\n{module}")) + start.len();
    let len = module[from..].find(end).unwrap_or(module.len() - from);
    &module[from..from + len]
}

fn documentation(module: &str) -> &str {
    section(module, "DOCUMENTATION = r'''", "'''")
}

fn returns(module: &str) -> &str {
    section(module, "RETURN = r'''", "'''")
}

fn argument_spec(module: &str) -> &str {
    section(module, "argument_spec = {", "\n}")
}

fn main_call(module: &str) -> &str {
    section(module, "def main():", "\n\n")
}

fn spec_line<'a>(spec: &'a str, option: &str) -> &'a str {
    let key = format!("'{option}':");
    spec.lines()
        .find(|l| l.trim_start().starts_with(&key))
        .unwrap_or_else(|| panic!("{option} missing from argument_spec:\n{spec}"))
}

fn carried_module() -> String {
    generate_resource_module(&noop::carried_resource(), PROVIDER, NAMESPACE, AUTHOR)
}

fn old_module() -> String {
    generate_resource_module(&noop::old_resource(), PROVIDER, NAMESPACE, AUTHOR)
}

#[test]
fn noop_marker_option_stays_accepted_and_documented() {
    let module = carried_module();
    let spec = argument_spec(&module);
    let line = spec_line(spec, noop::NOOP_CANONICAL);
    assert!(!line.contains("'required'"), "{line}");
    let doc = documentation(&module);
    assert!(doc.contains(&format!("    {}:", noop::NOOP_CANONICAL)), "{doc}");
    let attr = noop::carried_resource()
        .attributes
        .into_iter()
        .find(|a| a.canonical_name == noop::NOOP_CANONICAL)
        .expect("noop attribute");
    let message = attr.deprecation_message().expect("deprecation message");
    assert_eq!(message, noop::message());
    assert!(message.starts_with("deprecated, has no effect: "), "{message}");
    assert!(doc.contains(&message), "{doc}");
    assert!(doc.contains(noop::NOTE), "{doc}");
}

#[test]
fn noop_marker_warns_when_set() {
    let module = carried_module();
    let call = main_call(&module);
    let expected = format!(
        "noop={{{:?}: {{'msg': {:?}, 'version': {:?}, 'collection_name': {:?}}}}}",
        noop::NOOP_CANONICAL,
        noop::message(),
        noop::REMOVED_IN,
        format!("{NAMESPACE}.{PROVIDER}"),
    );
    assert!(call.contains(&expected), "{call}");
    let deprecate = section(AKEYLESS_CLIENT_PY, "def sent_params(", "\n\n\n");
    assert!(deprecate.contains("module.deprecate("), "{deprecate}");
    assert!(deprecate.contains("is not None"), "{deprecate}");
}

#[test]
fn noop_marker_option_is_never_sent() {
    let module = carried_module();
    assert!(main_call(&module).contains(&format!("noop={{{:?}", noop::NOOP_CANONICAL)));
    let sent = section(AKEYLESS_CLIENT_PY, "def sent_params(", "\n\n\n");
    assert!(sent.contains("if k not in noop"), "{sent}");
    assert!(!AKEYLESS_CLIENT_PY.contains("dict(module.params"), "a request body is built from unfiltered module.params");
    assert!(!AKEYLESS_CLIENT_PY.contains("compute_diff(current, module.params"));
    for helper in ["def run_standard_crud(", "def run_action_module(", "def run_info_module("] {
        let body = section(AKEYLESS_CLIENT_PY, helper, "\n\n\n");
        assert!(body.contains("noop: NoopOptions = None"), "{helper}");
        assert!(body.contains("params = sent_params(module, noop)"), "{helper}");
    }
}

#[test]
fn noop_marker_absent_on_the_old_resource_which_is_sent() {
    let module = old_module();
    assert!(!main_call(&module).contains("noop="), "{module}");
    spec_line(argument_spec(&module), noop::NOOP_CANONICAL);
    let doc = documentation(&module);
    assert!(doc.contains(&format!("    {}:", noop::NOOP_CANONICAL)));
    assert!(!doc.contains("deprecated, has no effect"), "{doc}");
}

#[test]
fn noop_marker_keeps_deprecated_enum_values() {
    for module in [carried_module(), old_module()] {
        let line = spec_line(argument_spec(&module), noop::ENUM_API);
        assert!(line.contains(&format!("'{}'", noop::DEPRECATED_ENUM_VALUE)), "{line}");
    }
}

#[test]
fn noop_marker_data_source_input_is_accepted_not_returned() {
    let module = generate_data_source_module(&noop::carried_data_source(), PROVIDER, NAMESPACE, AUTHOR);
    let line = spec_line(argument_spec(&module), noop::NOOP_DS_CANONICAL);
    assert!(!line.contains("'required'"), "{line}");
    assert!(documentation(&module).contains(&noop::message()));
    assert!(!returns(&module).contains(noop::NOOP_DS_CANONICAL), "{module}");
    assert!(main_call(&module).contains(&format!("noop={{{:?}", noop::NOOP_DS_CANONICAL)));
}

#[cfg(feature = "surface")]
#[test]
fn noop_marker_option_stays_in_the_accepted_surface() {
    use iac_forge::surface::{Attr, Verdict, judge};
    use std::fs;
    use std::path::Path;

    fn collection(dir: &Path, module: &str) {
        fs::create_dir_all(dir.join("plugins/modules")).unwrap();
        fs::create_dir_all(dir.join("plugins/doc_fragments")).unwrap();
        fs::write(dir.join("galaxy.yml"), format!("namespace: {NAMESPACE}\nname: {PROVIDER}\nversion: 1.0.0\n")).unwrap();
        fs::write(
            dir.join("plugins/doc_fragments/auth.py"),
            "class ModuleDocFragment(object):\n    DOCUMENTATION = r'''\noptions:\n  gateway_url:\n    type: str\n  access_id:\n    type: str\n  access_key:\n    type: str\n  access_type:\n    type: str\n    default: access_key\n'''\n",
        )
        .unwrap();
        fs::write(dir.join("plugins/modules/widget.py"), module).unwrap();
    }

    let old = tempfile::tempdir().unwrap();
    let new = tempfile::tempdir().unwrap();
    collection(old.path(), &old_module());
    collection(new.path(), &carried_module());
    let before = ansible_forge::surface::extract(old.path()).unwrap();
    let after = ansible_forge::surface::extract(new.path()).unwrap();
    assert!(after.findings.is_empty(), "{:?}", after.findings);
    let option = &after.root.groups["module"]["widget"].groups["option"][noop::NOOP_CANONICAL];
    assert!(matches!(option.attrs.get("noop"), Some(Attr::Info { .. })), "{option:?}");
    let verdict = judge(&before, &after, &ansible_forge::surface::WIDENING);
    assert_ne!(verdict.verdict, Verdict::Narrowed, "{:?}", verdict.violations);
}
