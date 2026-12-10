use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use iac_forge::surface::{Attr, Node, Surface, WidenTo};
use rustpython_parser::Parse;
use rustpython_parser::ast::{self, Constant, Expr, Stmt};
use serde_json::{Map, Value};
use serde_yaml::Value as Yaml;

pub const ECOSYSTEM: &str = "ansible-collection";

pub const WIDENING: WidenTo<'static> = WidenTo {
    top: "raw",
    pairs: &[("int", "float"), ("bool", "raw"), ("path", "str"), ("str", "path")],
};

const HELPERS: &[(&str, bool)] = &[
    ("run_standard_crud", true),
    ("run_info_module", true),
    ("run_action_module", false),
    ("AnsibleModule", false),
];

const CONSTRAINTS: &[&str] = &[
    "mutually_exclusive",
    "required_together",
    "required_one_of",
    "required_if",
    "required_by",
];

#[derive(Debug)]
pub struct SurfaceError(pub String);

impl std::fmt::Display for SurfaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SurfaceError {}

fn err(msg: impl Into<String>) -> SurfaceError {
    SurfaceError(msg.into())
}

pub fn extract(dir: &Path) -> Result<Surface, SurfaceError> {
    let (name, version) = identity(dir)?;
    let mut root = Node::new();
    let mut findings = Vec::new();

    let fragments = doc_fragments(dir, &name)?;
    let modules_dir = dir.join("plugins/modules");
    for (module_name, path) in python_files(&modules_dir)? {
        let source = fs::read_to_string(&path).map_err(|e| err(format!("{}: {e}", path.display())))?;
        let node = module_node(&module_name, &source, &fragments, &mut findings)
            .map_err(|e| err(format!("{}: {e}", path.display())))?;
        root.child("module", &module_name, node);
    }

    let plugins = dir.join("plugins");
    if plugins.is_dir() {
        for entry in sorted_dir(&plugins)? {
            let kind = entry.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            if kind == "modules" || !entry.is_dir() {
                continue;
            }
            for (plugin, _) in python_files_recursive(&entry, &entry)? {
                root.child(&format!("plugin.{kind}"), &plugin, Node::new());
            }
        }
    }

    routing(dir, &mut root)?;
    let mut surface = Surface::new(ECOSYSTEM, &name, &version, root);
    surface.findings = findings;
    Ok(surface)
}

fn identity(dir: &Path) -> Result<(String, String), SurfaceError> {
    let manifest = dir.join("MANIFEST.json");
    if manifest.exists() {
        let v: Value = serde_json::from_slice(&fs::read(&manifest).map_err(|e| err(e.to_string()))?)
            .map_err(|e| err(format!("MANIFEST.json: {e}")))?;
        let info = &v["collection_info"];
        return Ok((
            format!("{}.{}", info["namespace"].as_str().unwrap_or(""), info["name"].as_str().unwrap_or("")),
            info["version"].as_str().unwrap_or("").to_string(),
        ));
    }
    let galaxy = dir.join("galaxy.yml");
    let y: Yaml = serde_yaml::from_str(&fs::read_to_string(&galaxy).map_err(|e| err(format!("{}: {e}", galaxy.display())))?)
        .map_err(|e| err(format!("galaxy.yml: {e}")))?;
    let s = |k: &str| y.get(k).and_then(Yaml::as_str).unwrap_or("").to_string();
    Ok((format!("{}.{}", s("namespace"), s("name")), s("version")))
}

fn sorted_dir(dir: &Path) -> Result<Vec<PathBuf>, SurfaceError> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| err(format!("{}: {e}", dir.display())))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    v.sort();
    Ok(v)
}

fn python_files(dir: &Path) -> Result<Vec<(String, PathBuf)>, SurfaceError> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    Ok(sorted_dir(dir)?
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "py"))
        .filter_map(|p| {
            let stem = p.file_stem()?.to_string_lossy().into_owned();
            (stem != "__init__").then_some((stem, p))
        })
        .collect())
}

fn python_files_recursive(base: &Path, dir: &Path) -> Result<Vec<(String, PathBuf)>, SurfaceError> {
    let mut out = Vec::new();
    for p in sorted_dir(dir)? {
        if p.is_dir() {
            out.extend(python_files_recursive(base, &p)?);
        } else if p.extension().is_some_and(|e| e == "py") {
            let rel = p.strip_prefix(base).unwrap_or(&p).with_extension("");
            let key = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join(".");
            if !key.ends_with("__init__") {
                out.push((key, p));
            }
        }
    }
    Ok(out)
}

fn doc_fragments(dir: &Path, collection: &str) -> Result<BTreeMap<String, serde_yaml::Mapping>, SurfaceError> {
    let mut out = BTreeMap::new();
    for (name, path) in python_files(&dir.join("plugins/doc_fragments"))? {
        let source = fs::read_to_string(&path).map_err(|e| err(format!("{}: {e}", path.display())))?;
        let suite = ast::Suite::parse(&source, &name).map_err(|e| err(format!("{}: {e}", path.display())))?;
        for stmt in &suite {
            let Stmt::ClassDef(c) = stmt else { continue };
            for inner in &c.body {
                let Stmt::Assign(a) = inner else { continue };
                let [Expr::Name(target)] = a.targets.as_slice() else { continue };
                let Expr::Constant(k) = a.value.as_ref() else { continue };
                let Constant::Str(text) = &k.value else { continue };
                let doc: Yaml = serde_yaml::from_str(text).map_err(|e| err(format!("{}: {e}", path.display())))?;
                let options = doc.get("options").and_then(Yaml::as_mapping).cloned().unwrap_or_default();
                let key = if target.id.as_str() == "DOCUMENTATION" {
                    format!("{collection}.{name}")
                } else {
                    format!("{collection}.{name}.{}", target.id.as_str().to_lowercase())
                };
                out.insert(key, options);
            }
        }
    }
    Ok(out)
}

fn routing(dir: &Path, root: &mut Node) -> Result<(), SurfaceError> {
    let path = dir.join("meta/runtime.yml");
    if !path.exists() {
        return Ok(());
    }
    let y: Yaml = serde_yaml::from_str(&fs::read_to_string(&path).map_err(|e| err(e.to_string()))?)
        .map_err(|e| err(format!("meta/runtime.yml: {e}")))?;
    if let Some(req) = y.get("requires_ansible") {
        root.attrs.insert("requires_ansible".into(), Attr::Info { value: yaml_json(req) });
    }
    if let Some(groups) = y.get("action_groups").and_then(Yaml::as_mapping) {
        for (k, v) in groups {
            let members: BTreeSet<String> = v
                .as_sequence()
                .map(|s| s.iter().filter_map(|m| m.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            root.child("action_group", k.as_str().unwrap_or(""), Node::new().attr("members", Attr::Members { values: members }));
        }
    }
    if let Some(routes) = y.get("plugin_routing").and_then(Yaml::as_mapping) {
        for (kind, entries) in routes {
            let kind = kind.as_str().unwrap_or("");
            for (name, entry) in entries.as_mapping().into_iter().flatten() {
                let mut node = Node::new();
                if let Some(r) = entry.get("redirect") {
                    node.attrs.insert("redirect".into(), Attr::Exact { value: yaml_json(r) });
                }
                if let Some(t) = entry.get("tombstone") {
                    node.attrs.insert("tombstone".into(), Attr::Info { value: yaml_json(t) });
                }
                if let Some(d) = entry.get("deprecation") {
                    node.attrs.insert("deprecation".into(), Attr::Info { value: yaml_json(d) });
                }
                root.child(&format!("routing.{kind}"), name.as_str().unwrap_or(""), node);
            }
        }
    }
    Ok(())
}

fn yaml_json(y: &Yaml) -> Value {
    serde_json::to_value(y).unwrap_or(Value::Null)
}

struct Module {
    assigns: BTreeMap<String, Expr>,
    docs: BTreeMap<String, String>,
    call: Option<(String, Vec<ast::Keyword>)>,
}

fn scan(source: &str, path: &str) -> Result<Module, String> {
    let suite = ast::Suite::parse(source, path).map_err(|e| e.to_string())?;
    let mut m = Module { assigns: BTreeMap::new(), docs: BTreeMap::new(), call: None };
    for stmt in &suite {
        if let Stmt::Assign(a) = stmt {
            if let [Expr::Name(n)] = a.targets.as_slice() {
                if let Expr::Constant(c) = a.value.as_ref() {
                    if let Constant::Str(s) = &c.value {
                        m.docs.insert(n.id.to_string(), s.clone());
                    }
                }
                m.assigns.insert(n.id.to_string(), (*a.value).clone());
            }
        }
    }
    for stmt in &suite {
        if let Stmt::FunctionDef(f) = stmt {
            if f.name.as_str() == "main" {
                m.call = find_call(&f.body, &m.assigns);
            }
        }
    }
    Ok(m)
}

fn callee(e: &Expr) -> Option<String> {
    match e {
        Expr::Name(n) => Some(n.id.to_string()),
        Expr::Attribute(a) => Some(a.attr.to_string()),
        _ => None,
    }
}

fn find_call(body: &[Stmt], assigns: &BTreeMap<String, Expr>) -> Option<(String, Vec<ast::Keyword>)> {
    for stmt in body {
        let found = match stmt {
            Stmt::Expr(e) => call_in(&e.value),
            Stmt::Assign(a) => call_in(&a.value),
            Stmt::Return(r) => r.value.as_deref().and_then(call_in),
            Stmt::If(i) => find_call(&i.body, assigns).or_else(|| find_call(&i.orelse, assigns)),
            Stmt::Try(t) => find_call(&t.body, assigns),
            Stmt::With(w) => find_call(&w.body, assigns),
            _ => None,
        };
        if found.is_some() {
            return found;
        }
    }
    None
}

fn call_in(e: &Expr) -> Option<(String, Vec<ast::Keyword>)> {
    if let Expr::Call(c) = e {
        if let Some(name) = callee(&c.func) {
            if HELPERS.iter().any(|(h, _)| *h == name) {
                return Some((name, c.keywords.clone()));
            }
        }
        if let Expr::Attribute(a) = c.func.as_ref() {
            if let Some(found) = call_in(&a.value) {
                return Some(found);
            }
        }
        for k in &c.keywords {
            if let Some(found) = call_in(&k.value) {
                return Some(found);
            }
        }
        for a in &c.args {
            if let Some(found) = call_in(a) {
                return Some(found);
            }
        }
    }
    None
}

fn literal(e: &Expr, assigns: &BTreeMap<String, Expr>, depth: usize) -> Result<Value, String> {
    if depth > 32 {
        return Err("literal nesting too deep".into());
    }
    Ok(match e {
        Expr::Constant(c) => constant(&c.value)?,
        Expr::List(l) => Value::Array(l.elts.iter().map(|x| literal(x, assigns, depth + 1)).collect::<Result<_, _>>()?),
        Expr::Tuple(t) => Value::Array(t.elts.iter().map(|x| literal(x, assigns, depth + 1)).collect::<Result<_, _>>()?),
        Expr::Set(s) => Value::Array(s.elts.iter().map(|x| literal(x, assigns, depth + 1)).collect::<Result<_, _>>()?),
        Expr::Dict(d) => {
            let mut map = Map::new();
            for (k, v) in d.keys.iter().zip(&d.values) {
                let Some(k) = k else { return Err("dict unpacking is not a literal".into()) };
                let key = match literal(k, assigns, depth + 1)? {
                    Value::String(s) => s,
                    other => other.to_string(),
                };
                map.insert(key, literal(v, assigns, depth + 1)?);
            }
            Value::Object(map)
        }
        Expr::UnaryOp(u) if matches!(u.op, ast::UnaryOp::USub) => match literal(&u.operand, assigns, depth + 1)? {
            Value::Number(n) => n
                .as_i64()
                .map(|i| Value::from(-i))
                .or_else(|| n.as_f64().map(|f| Value::from(-f)))
                .ok_or("bad number")?,
            _ => return Err("unary minus on a non-number".into()),
        },
        Expr::Name(n) => match assigns.get(n.id.as_str()) {
            Some(v) => literal(v, assigns, depth + 1)?,
            None => return Err(format!("name {} is not a module-level literal", n.id)),
        },
        Expr::Call(c) if callee(&c.func).as_deref() == Some("dict") && c.args.is_empty() => {
            let mut map = Map::new();
            for k in &c.keywords {
                let Some(arg) = &k.arg else { return Err("dict(**x) is not a literal".into()) };
                map.insert(arg.to_string(), literal(&k.value, assigns, depth + 1)?);
            }
            Value::Object(map)
        }
        _ => return Err("expression is not a literal".into()),
    })
}

fn constant(c: &Constant) -> Result<Value, String> {
    Ok(match c {
        Constant::None => Value::Null,
        Constant::Bool(b) => Value::Bool(*b),
        Constant::Str(s) => Value::String(s.clone()),
        Constant::Int(i) => i.to_string().parse::<i64>().map(Value::from).map_err(|e| e.to_string())?,
        Constant::Float(f) => Value::from(*f),
        Constant::Tuple(t) => Value::Array(t.iter().map(constant).collect::<Result<_, _>>()?),
        _ => return Err("unsupported constant".into()),
    })
}

fn choice_key(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn option_type(spec: &Map<String, Value>) -> String {
    spec.get("type").and_then(Value::as_str).unwrap_or("str").to_string()
}

fn option_node(spec: &Map<String, Value>) -> Node {
    let ty = option_type(spec);
    let mut node = Node::new()
        .attr("type", Attr::Type { name: ty.clone() })
        .attr("required", Attr::Required { value: spec.get("required").and_then(Value::as_bool).unwrap_or(false) })
        .attr("default", Attr::Default { value: spec.get("default").filter(|v| !v.is_null()).cloned() })
        .attr("choices", Attr::Choices {
            values: spec.get("choices").and_then(Value::as_array).map(|a| a.iter().map(choice_key).collect()),
        })
        .attr("no_log", Attr::Info { value: spec.get("no_log").cloned().unwrap_or(Value::Bool(false)) });
    if ty == "list" {
        let elements = spec.get("elements").and_then(Value::as_str).unwrap_or("raw").to_string();
        node.attrs.insert("elements".into(), Attr::Type { name: elements });
    }
    if let Some(aliases) = spec.get("aliases").and_then(Value::as_array) {
        node.aliases = aliases.iter().filter_map(|a| a.as_str().map(str::to_string)).collect();
    }
    if let Some(Value::Object(sub)) = spec.get("options") {
        for (name, sub_spec) in sub {
            if let Value::Object(s) = sub_spec {
                node.child("option", name, option_node(s));
            }
        }
    }
    if let Some(r) = restrictions(spec) {
        node.attrs.insert("constraints".into(), Attr::Restrictions { values: r });
    }
    node
}

fn names(v: &Value) -> String {
    match v {
        Value::Array(a) => {
            let mut s: Vec<String> = a.iter().map(choice_key).collect();
            s.sort();
            s.join("|")
        }
        other => choice_key(other),
    }
}

fn restrictions(spec: &Map<String, Value>) -> Option<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for kind in CONSTRAINTS {
        match (kind, spec.get(*kind)) {
            (_, None | Some(Value::Null)) => {}
            (&"required_by", Some(Value::Object(m))) => {
                for (k, v) in m {
                    out.insert(format!("required_by:{k}:{}", names(v)));
                }
            }
            (&"required_if", Some(Value::Array(rows))) => {
                for row in rows {
                    if let Value::Array(r) = row {
                        let opt = r.first().map(choice_key).unwrap_or_default();
                        let val = r.get(1).map(choice_key).unwrap_or_default();
                        let req = r.get(2).map(names).unwrap_or_default();
                        let any = r.get(3).and_then(Value::as_bool).unwrap_or(false);
                        out.insert(format!("required_if:{opt}={val}:{req}{}", if any { ":any" } else { "" }));
                    }
                }
            }
            (_, Some(Value::Array(groups))) => {
                for g in groups {
                    out.insert(format!("{kind}:{}", names(g)));
                }
            }
            _ => {}
        }
    }
    (!out.is_empty()).then_some(out)
}

fn module_node(
    name: &str,
    source: &str,
    fragments: &BTreeMap<String, serde_yaml::Mapping>,
    findings: &mut Vec<String>,
) -> Result<Node, String> {
    let m = scan(source, name)?;
    let (helper, keywords) = m.call.clone().ok_or("main() calls no known module entry point")?;
    let mut kwargs = Map::new();
    for k in &keywords {
        if let Some(arg) = &k.arg {
            match literal(&k.value, &m.assigns, 0) {
                Ok(v) => {
                    kwargs.insert(arg.to_string(), v);
                }
                Err(e) if arg.as_str() == "argument_spec" || CONSTRAINTS.contains(&arg.as_str()) || arg.as_str() == "supports_check_mode" => {
                    return Err(format!("{arg}: {e}"));
                }
                Err(_) => {}
            }
        }
    }
    let Some(Value::Object(spec)) = kwargs.get("argument_spec") else {
        return Err("argument_spec is not a dict literal".into());
    };
    let default_check = HELPERS.iter().find(|(h, _)| *h == helper).map_or(false, |(_, c)| *c);
    let check_mode = if helper == "run_standard_crud" || helper == "run_info_module" {
        true
    } else {
        kwargs.get("supports_check_mode").and_then(Value::as_bool).unwrap_or(default_check)
    };

    let doc: Option<Yaml> = m.docs.get("DOCUMENTATION").map(|d| serde_yaml::from_str(d)).transpose().map_err(|e| format!("DOCUMENTATION: {e}"))?;
    let diff_mode = doc
        .as_ref()
        .and_then(|d| d.get("attributes"))
        .and_then(|a| a.get("diff_mode"))
        .and_then(|d| d.get("support"))
        .and_then(Yaml::as_str)
        .is_some_and(|s| s != "none");

    let mut node = Node::new()
        .attr("check_mode", Attr::Capability { value: check_mode })
        .attr("diff_mode", Attr::Capability { value: diff_mode })
        .attr("entry", Attr::Info { value: Value::String(helper.clone()) });
    if let Some(r) = restrictions(&kwargs) {
        node.attrs.insert("constraints".into(), Attr::Restrictions { values: r });
    }
    let noop = kwargs.get("noop").and_then(Value::as_object);
    for (opt, s) in spec {
        let Value::Object(s) = s else { return Err(format!("option {opt} is not a dict")) };
        let mut option = option_node(s);
        if let Some(marker) = noop.and_then(|n| n.get(opt)) {
            option.attrs.insert("noop".into(), Attr::Info { value: marker.clone() });
        }
        node.child("option", opt, option);
    }

    if let Some(doc) = &doc {
        let mut options = doc.get("options").and_then(Yaml::as_mapping).cloned().unwrap_or_default();
        let extends: Vec<String> = match doc.get("extends_documentation_fragment") {
            Some(Yaml::String(s)) => vec![s.clone()],
            Some(Yaml::Sequence(v)) => v.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
            _ => Vec::new(),
        };
        for fragment in &extends {
            match fragments.get(fragment) {
                Some(extra) => {
                    for (k, v) in extra {
                        options.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                }
                None if fragment.starts_with("ansible.builtin.") => {}
                None => findings.push(format!("module:{name} extends unknown fragment {fragment}")),
            }
        }
        cross_check(name, spec, Some(&Yaml::Mapping(options)), &mut Vec::new(), findings);
    } else {
        findings.push(format!("module:{name} has no DOCUMENTATION"));
    }

    let ret: Option<Yaml> = m.docs.get("RETURN").map(|d| serde_yaml::from_str(d)).transpose().map_err(|e| format!("RETURN: {e}"))?;
    if let Some(Yaml::Mapping(r)) = ret {
        for (k, v) in &r {
            node.child("return", k.as_str().unwrap_or(""), return_node(v));
        }
    }
    Ok(node)
}

fn return_node(v: &Yaml) -> Node {
    let mut node = Node::new();
    if let Some(t) = v.get("type").and_then(Yaml::as_str) {
        node.attrs.insert("type".into(), Attr::Type { name: t.to_string() });
    }
    if let Some(Yaml::Mapping(c)) = v.get("contains") {
        for (k, sub) in c {
            node.child("return", k.as_str().unwrap_or(""), return_node(sub));
        }
    }
    node
}

fn cross_check(module: &str, spec: &Map<String, Value>, doc: Option<&Yaml>, path: &mut Vec<String>, findings: &mut Vec<String>) {
    let empty = serde_yaml::Mapping::new();
    let doc = doc.and_then(Yaml::as_mapping).unwrap_or(&empty);
    let at = |path: &[String], opt: &str| {
        let mut p = path.to_vec();
        p.push(opt.to_string());
        format!("module:{module} option:{}", p.join("."))
    };
    for (opt, s) in spec {
        let Value::Object(s) = s else { continue };
        let Some(d) = doc.get(Yaml::String(opt.clone())) else {
            findings.push(format!("{} is in argument_spec but not DOCUMENTATION", at(path, opt)));
            continue;
        };
        let doc_type = d.get("type").and_then(Yaml::as_str).unwrap_or("str");
        if doc_type != option_type(s) {
            findings.push(format!("{} type: spec {} doc {doc_type}", at(path, opt), option_type(s)));
        }
        let doc_req = d.get("required").and_then(Yaml::as_bool).unwrap_or(false);
        let spec_req = s.get("required").and_then(Value::as_bool).unwrap_or(false);
        if doc_req != spec_req {
            findings.push(format!("{} required: spec {spec_req} doc {doc_req}", at(path, opt)));
        }
        let doc_default = d.get("default").map(yaml_json).filter(|v| !v.is_null());
        let spec_default = s.get("default").filter(|v| !v.is_null()).cloned();
        if doc_default != spec_default {
            findings.push(format!("{} default: spec {:?} doc {:?}", at(path, opt), spec_default, doc_default));
        }
        let doc_choices: Option<BTreeSet<String>> = d.get("choices").and_then(Yaml::as_sequence).map(|c| c.iter().map(|x| choice_key(&yaml_json(x))).collect());
        let spec_choices: Option<BTreeSet<String>> = s.get("choices").and_then(Value::as_array).map(|c| c.iter().map(choice_key).collect());
        if doc_choices != spec_choices {
            findings.push(format!("{} choices differ", at(path, opt)));
        }
        if let Some(Value::Object(sub)) = s.get("options") {
            path.push(opt.clone());
            cross_check(module, sub, d.get("suboptions").or_else(|| d.get("options")), path, findings);
            path.pop();
        }
    }
    for k in doc.keys() {
        if let Some(k) = k.as_str() {
            if !spec.contains_key(k) {
                findings.push(format!("{} is in DOCUMENTATION but not argument_spec", at(path, k)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iac_forge::surface::{Verdict, ViolationKind, judge};

    const MODULE: &str = r#"#!/usr/bin/python
DOCUMENTATION = r'''
module: thing
options:
  name:
    type: str
    required: true
  tags:
    type: list
    elements: str
  mode:
    type: str
    choices: [a, b]
    default: a
attributes:
  diff_mode:
    support: none
'''
RETURN = r'''
id:
  type: str
  returned: always
'''
from ansible_collections.x.y.plugins.module_utils.c import run_action_module

argument_spec = {
    'name': {'type': 'str', 'required': True, 'aliases': ['n']},
    'tags': {'type': 'list', 'elements': 'str'},
    'mode': {'type': 'str', 'choices': ['a', 'b'], 'default': 'a'},
}

def main():
    run_action_module(argument_spec=argument_spec, supports_check_mode=True, mutually_exclusive=[['name', 'tags']])

if __name__ == '__main__':
    main()
"#;

    fn collection(dir: &Path, module: &str) {
        fs::create_dir_all(dir.join("plugins/modules")).unwrap();
        fs::create_dir_all(dir.join("plugins/lookup")).unwrap();
        fs::create_dir_all(dir.join("meta")).unwrap();
        fs::write(dir.join("galaxy.yml"), "namespace: x\nname: y\nversion: 1.0.0\n").unwrap();
        fs::write(dir.join("plugins/modules/thing.py"), module).unwrap();
        fs::write(dir.join("plugins/lookup/secret.py"), "x = 1\n").unwrap();
        fs::write(dir.join("meta/runtime.yml"), "action_groups:\n  all:\n    - thing\nplugin_routing:\n  modules:\n    old_thing:\n      redirect: x.y.thing\n").unwrap();
    }

    #[test]
    fn extracts_the_module_surface() {
        let dir = tempfile::tempdir().unwrap();
        collection(dir.path(), MODULE);
        let s = extract(dir.path()).unwrap();
        assert_eq!(s.name, "x.y");
        let m = &s.root.groups["module"]["thing"];
        assert_eq!(m.attrs["check_mode"], Attr::Capability { value: true });
        assert_eq!(m.attrs["constraints"], Attr::Restrictions { values: ["mutually_exclusive:name|tags".to_string()].into() });
        let name = &m.groups["option"]["name"];
        assert!(name.aliases.contains("n"));
        assert_eq!(name.attrs["required"], Attr::Required { value: true });
        assert_eq!(m.groups["option"]["tags"].attrs["elements"], Attr::Type { name: "str".into() });
        assert_eq!(m.groups["return"]["id"].attrs["type"], Attr::Type { name: "str".into() });
        assert!(s.root.groups["plugin.lookup"].contains_key("secret"));
        assert!(s.root.groups["routing.modules"].contains_key("old_thing"));
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn cross_check_names_a_doc_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        collection(dir.path(), &MODULE.replace("    default: a\n", "    default: b\n"));
        let s = extract(dir.path()).unwrap();
        assert_eq!(s.findings.len(), 1, "{:?}", s.findings);
        assert!(s.findings[0].contains("option:mode default"));
    }

    #[test]
    fn a_planted_option_removal_is_red() {
        let old = tempfile::tempdir().unwrap();
        let new = tempfile::tempdir().unwrap();
        collection(old.path(), MODULE);
        collection(new.path(), &MODULE.replace("    'tags': {'type': 'list', 'elements': 'str'},\n", ""));
        let j = judge(&extract(old.path()).unwrap(), &extract(new.path()).unwrap(), &WIDENING);
        assert_eq!(j.verdict, Verdict::Narrowed);
        assert_eq!(j.violations.len(), 1);
        assert_eq!(j.violations[0].kind, ViolationKind::Removed);
        assert_eq!(j.violations[0].path, vec!["module:thing".to_string(), "option:tags".to_string()]);
    }

    #[test]
    fn a_rename_that_keeps_the_old_name_as_alias_passes() {
        let old = tempfile::tempdir().unwrap();
        let new = tempfile::tempdir().unwrap();
        collection(old.path(), MODULE);
        collection(new.path(), &MODULE.replace("'mode': {'type': 'str',", "'kind': {'aliases': ['mode'], 'type': 'str',"));
        let j = judge(&extract(old.path()).unwrap(), &extract(new.path()).unwrap(), &WIDENING);
        assert_eq!(j.verdict, Verdict::Superset, "{:?}", j.violations);
    }

    const CHAINED: &str = r#"DOCUMENTATION = r'''
module: thing
options:
  dest:
    type: path
    required: true
'''

def main():
    from ansible.module_utils.basic import AnsibleModule
    AnsibleModule(
        argument_spec={'dest': {'type': 'path', 'required': True}},
        supports_check_mode=True,
    ).exit_json(changed=False)
"#;

    #[test]
    fn a_doc_fragment_documents_the_options_it_carries() {
        let dir = tempfile::tempdir().unwrap();
        let with_auth = MODULE
            .replace("module: thing\n", "module: thing\nextends_documentation_fragment:\n  - x.y.auth\n")
            .replace("    'mode':", "    'gateway_url': {'type': 'str'},\n    'mode':");
        collection(dir.path(), &with_auth);
        let s = extract(dir.path()).unwrap();
        assert_eq!(s.findings.len(), 2, "{:?}", s.findings);
        fs::create_dir_all(dir.path().join("plugins/doc_fragments")).unwrap();
        fs::write(
            dir.path().join("plugins/doc_fragments/auth.py"),
            "class ModuleDocFragment(object):\n    DOCUMENTATION = r'''\noptions:\n  gateway_url:\n    type: str\n'''\n",
        )
        .unwrap();
        let s = extract(dir.path()).unwrap();
        assert!(s.findings.is_empty(), "{:?}", s.findings);
    }

    #[test]
    fn a_chained_inline_ansible_module_call_is_read() {
        let dir = tempfile::tempdir().unwrap();
        collection(dir.path(), CHAINED);
        let s = extract(dir.path()).unwrap();
        let m = &s.root.groups["module"]["thing"];
        assert_eq!(m.attrs["check_mode"], Attr::Capability { value: true });
        assert_eq!(m.groups["option"]["dest"].attrs["type"], Attr::Type { name: "path".into() });
    }

    #[test]
    fn a_non_literal_argument_spec_is_an_error_not_a_guess() {
        let dir = tempfile::tempdir().unwrap();
        collection(dir.path(), &MODULE.replace("argument_spec = {", "argument_spec = build() or {"));
        assert!(extract(dir.path()).is_err());
    }
}
