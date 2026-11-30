//! The version files: reading the current version and planning every rewrite in memory.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;
use toml::Table;

use crate::config::{self, Config, get_or, get_s, strs, truthy};
use crate::error::Result;
use crate::version::{Ctx, fill, parse_version};
use crate::{bail, err, py, pyre};

fn rx(p: &str) -> Regex {
    Regex::new(p).unwrap()
}

/// (start, end) of the body of `[header]` in a TOML file.
pub fn table_span(text: &str, header: &str) -> Option<(usize, usize)> {
    let m = rx(&format!(r"(?m)^\[{}\][ \t]*\n", regex::escape(header))).find(text)?;
    static NEXT: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^\["));
    let end = NEXT.find(&text[m.end()..]).map(|n| m.end() + n.start()).unwrap_or(text.len());
    Some((m.end(), end))
}

/// The version in `[header]`: `Some("workspace")` for `version.workspace = true`.
pub fn table_version(text: &str, header: &str) -> Option<String> {
    let (a, b) = table_span(text, header)?;
    let body = &text[a..b];
    static WS: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^version(\.workspace\s*=\s*true|\s*=\s*\{\s*workspace\s*=\s*true\s*\})"));
    static VER: LazyLock<Regex> = LazyLock::new(|| rx(r#"(?m)^version\s*=\s*"([^"]+)""#));
    if WS.is_match(body) {
        return Some("workspace".into());
    }
    VER.captures(body).map(|c| c[1].to_string())
}

pub fn set_table_version(text: &str, header: &str, old: &str, new: &str, what: &str) -> Result<String> {
    let Some((a, b)) = table_span(text, header) else {
        bail!("{what}: no [{header}] table");
    };
    let body = &text[a..b];
    let re = rx(&format!(r#"(?m)^(version\s*=\s*"){}""#, regex::escape(old)));
    let Some(c) = re.captures(body) else {
        bail!("{what}: [{header}] version is not {old}");
    };
    let m = c.get(0).unwrap();
    let nb = format!("{}{}{new}\"{}", &body[..m.start()], &c[1], &body[m.end()..]);
    Ok(format!("{}{nb}{}", &text[..a], &text[b..]))
}

pub fn package_name(text: &str) -> Option<String> {
    let (a, b) = table_span(text, "package")?;
    static NAME: LazyLock<Regex> = LazyLock::new(|| rx(r#"(?m)^name\s*=\s*"([^"]+)""#));
    NAME.captures(&text[a..b]).map(|c| c[1].to_string())
}

pub fn publish_flag(text: &str) -> bool {
    let Some((a, b)) = table_span(text, "package") else {
        return true;
    };
    static PUBLISH: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^publish\s*=\s*(false|true|\[[^\]]*\])"));
    !matches!(PUBLISH.captures(&text[a..b]), Some(c) if &c[1] == "false" || &c[1] == "[]")
}

pub fn members(cargo_toml: &str) -> Vec<String> {
    static MEMBERS: LazyLock<Regex> = LazyLock::new(|| rx(r"(?ms)^members\s*=\s*\[(.*?)\]"));
    static COMMENT: LazyLock<Regex> = LazyLock::new(|| rx(r"#[^\n]*"));
    static QUOTED: LazyLock<Regex> = LazyLock::new(|| rx(r#""([^"]+)""#));
    let Some(c) = MEMBERS.captures(cargo_toml) else {
        return vec![];
    };
    let body = COMMENT.replace_all(&c[1], "");
    QUOTED.captures_iter(&body).map(|c| c[1].to_string()).collect()
}

pub fn bump_lock(text: &str, names: &BTreeSet<String>, new: &str) -> (String, BTreeSet<String>) {
    static PKG: LazyLock<Regex> = LazyLock::new(|| rx(r#"(\[\[package\]\]\nname = "([^"]+)"\nversion = ")[^"]+"(\n(source = )?)"#));
    let mut done = BTreeSet::new();
    let res = PKG
        .replace_all(text, |c: &regex::Captures| {
            if names.contains(&c[2]) && c.get(4).is_none() {
                done.insert(c[2].to_string());
                format!("{}{new}\"{}", &c[1], &c[3])
            } else {
                c[0].to_string()
            }
        })
        .into_owned();
    (res, done)
}

/// One planned file: its text before (None: created) and after (None: deleted).
pub type Edit = (Option<String>, Option<String>);

/// Every file the release rewrites, in memory; nothing is written until the cut applies it.
pub struct Plan {
    pub root: PathBuf,
    pub edits: IndexMap<String, Edit>,
    pub stage_all: Vec<String>,
    pub lock_names: BTreeSet<String>,
    pub build: Option<i64>,
}

impl Plan {
    pub fn new(root: &Path) -> Plan {
        Plan { root: root.to_path_buf(), edits: IndexMap::new(), stage_all: vec![], lock_names: BTreeSet::new(), build: None }
    }

    pub fn read(&self, rel: &str) -> Result<String> {
        if let Some((_, n)) = self.edits.get(rel) {
            return n.clone().ok_or_else(|| err!("{rel}: removed earlier in the plan"));
        }
        py::read_text(&self.root.join(rel))
    }

    pub fn put(&mut self, rel: &str, new: String) -> Result<()> {
        let old = match self.edits.get(rel) {
            Some((o, _)) => o.clone(),
            None => {
                let p = self.root.join(rel);
                if p.exists() { Some(py::read_text(&p)?) } else { None }
            }
        };
        if old.as_deref() == Some(new.as_str()) {
            self.edits.shift_remove(rel);
        } else {
            self.edits.insert(rel.to_string(), (old, Some(new)));
        }
        Ok(())
    }

    pub fn paths(&self, pattern: &str, ctx: &Ctx, optional: bool) -> Result<Vec<String>> {
        let pat = fill(pattern, ctx, false);
        let hits = if py::has_magic(&pat) {
            let full = py::display(&self.root.join(&pat));
            let root = py::norm(&self.root);
            let mut hits: Vec<String> = py::glob(&full)
                .into_iter()
                .filter(|p| Path::new(p).is_file())
                .filter_map(|p| Path::new(&p).strip_prefix(&root).ok().map(py::display))
                .collect();
            hits.sort();
            hits
        } else if self.root.join(&pat).is_file() {
            vec![pat.clone()]
        } else {
            vec![]
        };
        if hits.is_empty() && !optional {
            bail!("{pat}: no such file (mark it optional = true if it may be missing)");
        }
        Ok(hits)
    }
}

fn entry_paths(e: &Table) -> Vec<String> {
    let paths = strs(e.get("paths"));
    if truthy(e.get("paths")) {
        return paths;
    }
    match e.get("path") {
        Some(v) => vec![config::s(v)],
        None => vec![],
    }
}

/// The project version from the primary [[files]] entry (primary = true, else the first).
pub fn read_current(root: &Path, cfg: &Config) -> Result<String> {
    let files = cfg.files();
    let Some(e) = files.iter().find(|f| truthy(f.get("primary"))).or(files.first()) else {
        bail!("release.toml has no [[files]] entries (the version files)");
    };
    let kind = get_s(e, "kind");
    let path = match e.get("path").filter(|v| truthy(Some(v))) {
        Some(v) => Some(config::s(v)),
        None => strs(e.get("paths")).into_iter().next(),
    };
    let Some(path) = path else {
        bail!("the primary [[files]] entry has no path");
    };
    let text = py::read_text(&root.join(&path))?;
    let v = match kind.as_deref() {
        Some("cargo-workspace") => table_version(&text, "workspace.package"),
        Some("cargo-package") => table_version(&text, "package"),
        Some("pubspec") => {
            static PUB: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^version:\s*([0-9.]+(?:-[0-9A-Za-z.]+)?)(\+\d+)?\s*$"));
            PUB.captures(&text).map(|c| c[1].to_string())
        }
        Some("regex") if truthy(e.get("read")) => {
            let re = pyre::compile(&get_or(e, "read", ""), true)?;
            match pyre::search(&re, &text)? {
                Some(c) => pyre::group(&c, "v")?,
                None => None,
            }
        }
        _ => bail!("the primary [[files]] entry ({}) can't give the version; mark a cargo or pubspec entry primary", py::str_opt(kind.as_deref())),
    };
    match v {
        Some(v) if v != "workspace" && !v.is_empty() => {
            parse_version(&v)?;
            Ok(v)
        }
        _ => bail!("{path}: no version found for kind {}", py::str_opt(kind.as_deref())),
    }
}

pub fn plan_files(root: &Path, cfg: &Config, ctx: &mut Ctx) -> Result<Plan> {
    let mut plan = Plan::new(root);
    let old = ctx["old"].clone();
    let new = ctx["version"].clone();
    for e in cfg.files() {
        let kind = get_s(e, "kind");
        let opt = truthy(e.get("optional"));
        let pats = entry_paths(e);
        match kind.as_deref() {
            Some("cargo-workspace") => plan_workspace(&mut plan, e, &pats, &old, &new)?,
            Some("cargo-package") => {
                for pat in &pats {
                    for rel in plan.paths(pat, ctx, opt)? {
                        let t = plan.read(&rel)?;
                        let v = table_version(&t, "package");
                        if v.as_deref() != Some(old.as_str()) {
                            bail!("{rel} is at {}, expected {old} (versions out of step)", py::str_opt(v.as_deref()));
                        }
                        plan.put(&rel, set_table_version(&t, "package", &old, &new, &rel)?)?;
                        if let Some(n) = package_name(&t) {
                            plan.lock_names.insert(n);
                        }
                    }
                }
            }
            Some("cargo-lock") => {
                let packages = e.get("packages");
                let auto = match packages {
                    None => true,
                    Some(v) => config::s(v) == "auto" && v.is_str(),
                };
                let names: BTreeSet<String> = if auto {
                    plan.lock_names.clone()
                } else {
                    let mut n: BTreeSet<String> = strs(packages).into_iter().collect();
                    if truthy(e.get("include_auto")) {
                        n.extend(plan.lock_names.iter().cloned());
                    }
                    n
                };
                let pats = if pats.is_empty() { vec!["Cargo.lock".to_string()] } else { pats.clone() };
                for pat in &pats {
                    for rel in plan.paths(pat, ctx, opt)? {
                        let (t, done) = bump_lock(&plan.read(&rel)?, &names, &new);
                        if done.is_empty() && !opt {
                            let list: Vec<&String> = names.iter().collect();
                            bail!("{rel}: none of {} found", py::repr_list(&list));
                        }
                        if let Some(toml::Value::Array(_)) = packages {
                            let missing: Vec<String> =
                                strs(packages).into_iter().filter(|p| !done.contains(p)).collect::<BTreeSet<_>>().into_iter().collect();
                            if !missing.is_empty() {
                                bail!("{rel}: missing {}", py::repr_list(&missing));
                            }
                        }
                        plan.put(&rel, t)?;
                    }
                }
            }
            Some("pubspec") => plan_pubspec(&mut plan, e, &pats, ctx, opt, &old, &new)?,
            Some("regex") => {
                let Some(pattern) = get_s(e, "pattern") else { bail!("[[files]] regex entry without pattern") };
                let Some(repl) = get_s(e, "replace") else { bail!("[[files]] regex entry without replace") };
                let count: i64 = match e.get("count") {
                    None => 1,
                    Some(toml::Value::Integer(i)) => *i,
                    Some(v) => config::s(v).trim().parse().map_err(|_| err!("[[files]] count {} is not a number", config::repr(v)))?,
                };
                for pat in &pats {
                    for rel in plan.paths(pat, ctx, opt)? {
                        let re = pyre::compile(&fill(&pattern, ctx, true), true)?;
                        let text = plan.read(&rel)?;
                        let hits = pyre::count(&re, &text)?;
                        if count != 0 && hits as i64 != count && !opt {
                            bail!("{rel}: expected {count} match(es) of {}, found {hits}", py::repr(&pattern));
                        }
                        if hits == 0 && !opt {
                            bail!("{rel}: no match for {}", py::repr(&pattern));
                        }
                        let r = fill(&repl, ctx, false).replace('\\', "\\\\").replace("\\\\g<", "\\g<");
                        let limit = if count > 0 { count as usize } else { 0 };
                        plan.put(&rel, pyre::sub_expand(&re, &r, &text, limit)?)?;
                    }
                }
            }
            Some("replace") => {
                for pat in &pats {
                    for rel in plan.paths(pat, ctx, opt)? {
                        let text = plan.read(&rel)?;
                        let mut cur = old.clone();
                        if let Some(detect) = get_s(e, "detect").filter(|d| !d.is_empty()) {
                            let re = pyre::compile(&detect, true)?;
                            match pyre::search(&re, &text)? {
                                Some(c) => cur = pyre::group(&c, "v")?.unwrap_or_default(),
                                None if opt => continue,
                                None => bail!("{rel}: no match for detect {}", py::repr(&detect)),
                            }
                        }
                        if cur == new {
                            continue;
                        }
                        if !text.contains(&cur) && !opt {
                            bail!("{rel} does not contain {cur}");
                        }
                        let replaced = py_replace(&text, &cur, &new);
                        plan.put(&rel, replaced)?;
                    }
                }
            }
            Some("insert-after") => {
                for pat in &pats {
                    for rel in plan.paths(pat, ctx, opt)? {
                        let text = plan.read(&rel)?;
                        let mut lines: Vec<String> = text.split('\n').map(str::to_string).collect();
                        let pattern = get_or(e, "pattern", "");
                        let re = pyre::compile(&fill(&pattern, ctx, true), false)?;
                        if let Some(exists) = get_s(e, "exists").filter(|x| !x.is_empty()) {
                            let ex = pyre::compile(&fill(&exists, ctx, true), false)?;
                            for l in &lines {
                                if pyre::is_match(&ex, l)? {
                                    bail!("{rel}: already has a line for {new}");
                                }
                            }
                        }
                        let mut idx = vec![];
                        for (i, l) in lines.iter().enumerate() {
                            if pyre::is_match(&re, l)? {
                                idx.push(i);
                            }
                        }
                        if idx.len() != 1 {
                            if opt {
                                continue;
                            }
                            bail!("{rel}: expected exactly one line matching {}, found {}", py::repr(&pattern), idx.len());
                        }
                        lines.insert(idx[0] + 1, fill(&get_or(e, "line", ""), ctx, false));
                        plan.put(&rel, lines.join("\n"))?;
                    }
                }
            }
            Some("move") => {
                let src = fill(&get_or(e, "from", ""), ctx, false);
                let dst = fill(&get_or(e, "to", ""), ctx, false);
                let sd = plan.root.join(&src);
                if !sd.is_dir() {
                    if opt {
                        continue;
                    }
                    bail!("{src}: no such directory to move");
                }
                if plan.root.join(&dst).exists() {
                    bail!("{dst} already exists");
                }
                let replace_contents = e.get("replace_contents").map(|v| truthy(Some(v))).unwrap_or(true);
                let root = py::norm(&plan.root);
                for f in py::rglob(&sd).into_iter().filter(|p| p.is_file()) {
                    let r_old = py::display(py::norm(&f).strip_prefix(&root).unwrap_or(&f));
                    let inner = py::norm(&f);
                    let inner = inner.strip_prefix(py::norm(&sd)).unwrap_or(&f);
                    let r_new = py::display(&Path::new(&dst).join(inner));
                    let t = py::read_text(&f)?;
                    let moved = if replace_contents { py_replace(&t, &old, &new) } else { t.clone() };
                    plan.edits.insert(r_old, (Some(t), None));
                    plan.edits.insert(r_new, (None, Some(moved)));
                }
                plan.stage_all.push(src);
                plan.stage_all.push(dst);
            }
            _ => bail!("unknown [[files]] kind {}", py::repr_opt(kind.as_deref())),
        }
    }
    Ok(plan)
}

/// Python `str.replace(old, new)` (an empty `old` inserts `new` between every character).
fn py_replace(text: &str, old: &str, new: &str) -> String {
    if !old.is_empty() {
        return text.replace(old, new);
    }
    let mut out = String::from(new);
    for c in text.chars() {
        out.push(c);
        out.push_str(new);
    }
    out
}

fn plan_workspace(plan: &mut Plan, e: &Table, pats: &[String], old: &str, new: &str) -> Result<()> {
    let rel = pats.first().cloned().unwrap_or_else(|| "Cargo.toml".into());
    let mut text = plan.read(&rel)?;
    if table_version(&text, "workspace.package").as_deref() != Some(old) {
        bail!("{rel}: [workspace.package] version is not {old}");
    }
    text = set_table_version(&text, "workspace.package", old, new, &rel)?;
    if let Some(name) = package_name(&text) {
        let pv = table_version(&text, "package");
        if pv.as_deref() == Some("workspace") || pv.as_deref() == Some(old) {
            if pv.as_deref() == Some(old) {
                text = set_table_version(&text, "package", old, new, &rel)?;
            }
            plan.lock_names.insert(name);
        }
    }
    plan.put(&rel, text.clone())?;
    let follow: BTreeSet<String> = strs(e.get("follow")).into_iter().collect();
    let base = Path::new(&rel).parent().map(Path::to_path_buf).unwrap_or_default();
    if get_or(e, "members", "matching") == "none" {
        return Ok(());
    }
    for mem in members(&text) {
        let mrel = py::display(&base.join(&mem).join("Cargo.toml"));
        if !plan.root.join(&mrel).is_file() {
            continue;
        }
        let mt = plan.read(&mrel)?;
        let v = table_version(&mt, "package");
        let nm = package_name(&mt);
        match v.as_deref() {
            Some("workspace") => {
                if let Some(n) = nm {
                    plan.lock_names.insert(n);
                }
            }
            Some(v) if !v.is_empty() && (v == old || follow.contains(&mem)) => {
                let v = v.to_string();
                plan.put(&mrel, set_table_version(&mt, "package", &v, new, &mrel)?)?;
                if let Some(n) = nm {
                    plan.lock_names.insert(n);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn plan_pubspec(plan: &mut Plan, e: &Table, pats: &[String], ctx: &mut Ctx, opt: bool, old: &str, new: &str) -> Result<()> {
    let mode = get_or(e, "build", "keep");
    let mut rels = vec![];
    for pat in pats {
        rels.extend(plan.paths(pat, ctx, opt)?);
    }
    let re = rx(&format!(r"(?m)^version:\s*{}(?:\+(\d+))?[ \t]*$", regex::escape(old)));
    let mut builds: IndexMap<String, Option<String>> = IndexMap::new();
    for rel in &rels {
        let text = plan.read(rel)?;
        let Some(c) = re.captures(&text) else {
            bail!("{rel}: expected 'version: {old}[+N]'");
        };
        builds.insert(rel.clone(), c.get(1).map(|m| m.as_str().to_string()));
    }
    if mode == "increment" {
        let got: BTreeSet<Option<String>> = builds.values().cloned().collect();
        if got.contains(&None) || got.len() != 1 {
            let shown: Vec<String> = builds.iter().map(|(k, v)| format!("{}: {}", py::repr(k), py::repr_opt(v.as_deref()))).collect();
            bail!("pubspec build numbers differ or are missing: {{{}}}", shown.join(", "));
        }
        let b: i64 = got.into_iter().next().flatten().unwrap().parse().map_err(|_| err!("bad build number"))?;
        plan.build = Some(b + 1);
        ctx.insert("build".into(), (b + 1).to_string());
    }
    for rel in &rels {
        let b = builds[rel].clone();
        let suffix = if mode == "increment" {
            format!("+{}", plan.build.unwrap())
        } else if mode == "keep" {
            b.map(|b| format!("+{b}")).unwrap_or_default()
        } else {
            String::new()
        };
        let text = plan.read(rel)?;
        let replaced = re.replacen(&text, 1, regex::NoExpand(&format!("version: {new}{suffix}"))).into_owned();
        plan.put(rel, replaced)?;
    }
    Ok(())
}
