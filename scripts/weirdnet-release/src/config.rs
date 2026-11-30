//! `release.toml`: loading, the helpers pin, defaults, and Python-like access to its values.

use std::collections::HashMap;
use std::path::Path;

use toml::{Table, Value};

use crate::bail;
use crate::error::Result;
use crate::py;

pub const CONFIG: &str = "release.toml";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Python truthiness of a TOML value (`false`, `0`, `""`, `[]` and `{}` are false).
pub fn truthy(v: Option<&Value>) -> bool {
    match v {
        None => false,
        Some(Value::Boolean(b)) => *b,
        Some(Value::Integer(i)) => *i != 0,
        Some(Value::Float(f)) => *f != 0.0,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Table(t)) => !t.is_empty(),
        Some(Value::Datetime(_)) => true,
    }
}

/// Python `str()` of a TOML value.
pub fn s(v: &Value) -> String {
    match v {
        Value::String(x) => x.clone(),
        Value::Boolean(true) => "True".into(),
        Value::Boolean(false) => "False".into(),
        other => repr(other),
    }
}

/// Python `str()` of an optional value (`None` when missing).
pub fn s_opt(v: Option<&Value>) -> String {
    v.map(s).unwrap_or_else(|| "None".into())
}

/// Python `repr()` of a TOML value.
pub fn repr(v: &Value) -> String {
    match v {
        Value::String(x) => py::repr(x),
        Value::Integer(i) => i.to_string(),
        Value::Float(f) => format!("{f:?}"),
        Value::Boolean(true) => "True".into(),
        Value::Boolean(false) => "False".into(),
        Value::Datetime(d) => d.to_string(),
        Value::Array(a) => format!("[{}]", a.iter().map(repr).collect::<Vec<_>>().join(", ")),
        Value::Table(t) => format!("{{{}}}", t.iter().map(|(k, v)| format!("{}: {}", py::repr(k), repr(v))).collect::<Vec<_>>().join(", ")),
    }
}

/// Iterate a value the way Python's `for x in value` does for the shapes release.toml uses:
/// an array's items, or a string's characters.
pub fn items(v: Option<&Value>) -> Vec<Value> {
    match v {
        Some(Value::Array(a)) => a.clone(),
        Some(Value::String(x)) => x.chars().map(|c| Value::String(c.to_string())).collect(),
        Some(Value::Table(t)) => t.keys().map(|k| Value::String(k.clone())).collect(),
        _ => vec![],
    }
}

/// Like `items`, as strings.
pub fn strs(v: Option<&Value>) -> Vec<String> {
    items(v).iter().map(s).collect()
}

/// The tables of an array of tables (`[[files]]`).
pub fn tables(v: Option<&Value>) -> Vec<&Table> {
    match v {
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_table).collect(),
        _ => vec![],
    }
}

/// `t.get(k)` as a string, `None` when missing.
pub fn get_s(t: &Table, k: &str) -> Option<String> {
    t.get(k).map(s)
}

/// `t.get(k, default)` as a string.
pub fn get_or(t: &Table, k: &str, default: &str) -> String {
    t.get(k).map(s).unwrap_or_else(|| default.to_string())
}

/// `t.get(k) or {}` for a table value.
pub fn sub<'a>(t: &'a Table, k: &str) -> Option<&'a Table> {
    match t.get(k) {
        Some(Value::Table(x)) if !x.is_empty() => Some(x),
        _ => None,
    }
}

pub struct Config {
    pub t: Table,
}

impl Config {
    pub fn get(&self, k: &str) -> Option<&Value> {
        self.t.get(k)
    }
    pub fn str(&self, k: &str) -> String {
        self.t.get(k).map(s).unwrap_or_default()
    }
    pub fn project(&self) -> String {
        self.str("project")
    }
    pub fn tag_prefix(&self) -> String {
        get_or(&self.t, "tag_prefix", "v")
    }
    pub fn sub(&self, k: &str) -> Option<&Table> {
        sub(&self.t, k)
    }
    pub fn files(&self) -> Vec<&Table> {
        tables(self.t.get("files"))
    }
}

pub fn parse_toml(text: &str) -> Result<Table> {
    match text.parse::<Table>() {
        Ok(t) => Ok(t),
        Err(e) => bail!("release.toml: {}", e.message()),
    }
}

pub fn load_config(root: &Path, path: Option<&str>) -> Result<Config> {
    let p = match path {
        Some(x) => Path::new(x).to_path_buf(),
        None => root.join(CONFIG),
    };
    let name = p.file_name().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
    if !p.is_file() {
        let parent = p.parent().map(py::display).unwrap_or_else(|| ".".into());
        bail!("no {name} in {parent} (see weirdnet-project-helpers/README.md)");
    }
    let mut t = parse_toml(&py::read_text(&p)?)?;
    let want = t.get("helpers");
    if truthy(want) && want.map(s).as_deref() != Some(VERSION) {
        bail!(
            "{name} wants weirdnet-project-helpers {}, this tool is {VERSION}; re-vendor it with weirdnet-project-helpers' weirdnet-vendor",
            s_opt(want)
        );
    }
    if !truthy(t.get("files")) {
        bail!("{name} has no [[files]] entries (the version files)");
    }
    let root_name = root.file_name().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
    for (k, v) in [
        ("project", root_name.as_str()),
        ("branch", "main"),
        ("remote", "origin"),
        ("commit_message", "release: {tag}"),
        ("tag_message", "{tag}"),
        ("timezone", "America/New_York"),
    ] {
        t.entry(k).or_insert_with(|| Value::String(v.to_string()));
    }
    Ok(Config { t })
}

/// [env] sets variables only when they are not set already (e.g. CARGO_TARGET_DIR).
pub fn apply_env(cfg: &Config) -> HashMap<String, String> {
    let mut env: HashMap<String, String> =
        std::env::vars_os().map(|(k, v)| (k.to_string_lossy().into_owned(), v.to_string_lossy().into_owned())).collect();
    if let Some(Value::Table(e)) = cfg.get("env") {
        for (k, v) in e {
            env.entry(k.clone()).or_insert_with(|| s(v));
        }
    }
    env
}
