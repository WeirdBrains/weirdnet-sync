//! crates.io: the sparse index, [[requires]] crates released in lockstep, and publishing.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::process::Command;
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;
use serde_json::Value as Json;
use toml::Table;

use crate::config::{Config, get_or, get_s, strs};
use crate::error::Result;
use crate::files::{Edit, Plan, package_name, publish_flag, table_version};
use crate::proc::{confirm, git_try, tool};
use crate::version::{Ctx, fill, is_prerelease, parse_version};
use crate::{bail, err, http, out, py};

pub const CRATES_IO_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";

fn rx(p: &str) -> Regex {
    Regex::new(p).unwrap()
}

/// Index lines (vers, cksum, yanked, ...) for `name` from the crates.io sparse index.
pub fn crates_index_entries(name: &str) -> Result<Vec<Json>> {
    let base = tool("WEIRDNET_RELEASE_CRATES_INDEX", "https://index.crates.io");
    let n = name.to_lowercase();
    let chars: Vec<char> = n.chars().collect();
    let sl = |a: usize, b: usize| chars[a.min(chars.len())..b.min(chars.len())].iter().collect::<String>();
    let pfx = match chars.len() {
        1 => "1".to_string(),
        2 => "2".to_string(),
        3 => format!("3/{}", sl(0, 1)),
        _ => format!("{}/{}", sl(0, 2), sl(2, 4)),
    };
    let body = if !base.contains("://") {
        let f = Path::new(&base).join(&pfx).join(&n);
        if f.is_file() { py::read_text(&f)? } else { String::new() }
    } else {
        match http::get_text(&format!("{base}/{pfx}/{n}")) {
            Ok(Some(b)) => b,
            Ok(None) => return Ok(vec![]),
            Err(e) => bail!("crates.io index for {name}: {e}"),
        }
    };
    let mut res = vec![];
    for l in py::splitlines(&body, false) {
        if py::strip(l).is_empty() {
            continue;
        }
        res.push(serde_json::from_str(l).map_err(|e| err!("crates.io index for {name}: {e}"))?);
    }
    Ok(res)
}

/// Published versions of `name`.
pub fn crates_index(name: &str) -> Result<BTreeSet<String>> {
    Ok(crates_index_entries(name)?.iter().filter_map(|e| e.get("vers").and_then(Json::as_str).map(str::to_string)).collect())
}

static DEP_TABLE: LazyLock<Regex> = LazyLock::new(|| rx(r"^(?:workspace\.|target\.[^\]]*\.)?(?:dev-|build-)?dependencies$"));

/// (header, body start, body end) for every [table] ([[arrays]] included).
pub fn sections(text: &str) -> Vec<(String, usize, usize)> {
    static HEAD: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^\[\[?([^\]\n]+)\]\]?[ \t]*$"));
    let heads: Vec<(String, usize, usize)> =
        HEAD.captures_iter(text).map(|c| (py::strip(&c[1]).to_string(), c.get(0).unwrap().start(), c.get(0).unwrap().end())).collect();
    let n = text.len();
    heads
        .iter()
        .enumerate()
        .map(|(i, (h, _, e))| {
            let a = (e + 1).min(n);
            let b = heads.get(i + 1).map(|x| x.1).unwrap_or(n).max(a);
            (h.clone(), a, b)
        })
        .collect()
}

fn key(name: &str) -> String {
    format!(r#"(?:{0}|"{0}")"#, regex::escape(name))
}

/// (span start, span end, spec text) for each declaration of dependency `name`.
pub fn dependency_specs(text: &str, name: &str) -> Vec<(usize, usize, String)> {
    let k = key(name);
    let inline = rx(&format!(r#"(?m)^{k}[ \t]*=[ \t]*("[^"\n]*"|\{{[^}}\n]*\}})"#));
    let table = rx(&format!(r"^(?:workspace\.|target\.[^\]]*\.)?(?:dev-|build-)?dependencies\.{k}$"));
    let mut res = vec![];
    for (h, a, b) in sections(text) {
        let body = &text[a..b];
        if DEP_TABLE.is_match(&h) {
            for c in inline.captures_iter(body) {
                let g = c.get(1).unwrap();
                res.push((a + g.start(), a + g.end(), g.as_str().to_string()));
            }
        } else if table.is_match(&h) {
            res.push((a, b, body.to_string()));
        }
    }
    res
}

/// The manifest must declare `name` from crates.io: no path/git/registry source and no
/// [patch]/[replace] override.
pub fn check_required_manifest(text: &str, name: &str, rel: &str) -> Result<()> {
    let specs = dependency_specs(text, name);
    if specs.is_empty() {
        bail!("{rel}: no dependency on {name}");
    }
    static SRC: LazyLock<Regex> = LazyLock::new(|| rx(r"(?:^|[{,\s])(path|git|registry|registry-index)\s*="));
    for (_, _, spec) in &specs {
        if SRC.is_match(spec) {
            bail!("{rel}: {name} must come from crates.io for a release (found {})", py::repr(py::strip(spec)));
        }
    }
    check_no_override(text, name, rel)
}

pub fn check_no_override(text: &str, name: &str, rel: &str) -> Result<()> {
    let k = key(name);
    let assign = rx(&format!(r"(?m)^{k}\s*="));
    let dotted = rx(&format!(r"\.{k}$"));
    let replace = rx(&format!(r#"(?m)^"{}:"#, regex::escape(name)));
    for (h, a, b) in sections(text) {
        if h.starts_with("patch.") && (assign.is_match(&text[a..b]) || dotted.is_match(&h)) {
            bail!("{rel}: [{h}] overrides {name}; remove it before releasing");
        }
        if h == "replace" && replace.is_match(&text[a..b]) {
            bail!("{rel}: [replace] overrides {name}; remove it before releasing");
        }
    }
    Ok(())
}

/// Set every declaration of `name` to `=version` (or `version` when not exact).
pub fn pin_required(text: &str, name: &str, version: &str, rel: &str, exact: bool) -> Result<String> {
    let want = format!("{}{version}", if exact { "=" } else { "" });
    static VKEY: LazyLock<Regex> = LazyLock::new(|| rx(r#"(?m)((?:^|[{,\s])version\s*=\s*)"[^"]*""#));
    let mut specs = dependency_specs(text, name);
    specs.sort();
    let mut out = String::new();
    let mut last = 0;
    for (a, b, spec) in specs {
        let new = if spec.starts_with('"') {
            format!("\"{want}\"")
        } else {
            let Some(c) = VKEY.captures(&spec) else {
                bail!("{rel}: {name} has no version key to pin");
            };
            let m = c.get(0).unwrap();
            format!("{}{}\"{want}\"{}", &spec[..m.start()], &c[1], &spec[m.end()..])
        };
        out.push_str(&text[last.min(a)..a]);
        out.push_str(&new);
        last = b;
    }
    out.push_str(&text[last.min(text.len())..]);
    Ok(out)
}

/// {name, version, source, checksum} of each Cargo.lock package.
pub fn lock_packages(text: &str) -> Vec<HashMap<String, String>> {
    static SPLIT: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^\[\[package\]\][ \t]*$"));
    static FIELD: LazyLock<Regex> = LazyLock::new(|| rx(r#"(?m)^(name|version|source|checksum)\s*=\s*"([^"]*)""#));
    SPLIT.split(text).skip(1).map(|block| FIELD.captures_iter(block).map(|c| (c[1].to_string(), c[2].to_string())).collect()).collect()
}

pub struct Required {
    pub entry: Table,
    pub version: String,
    pub cksum: Option<String>,
}

impl Required {
    pub fn krate(&self) -> String {
        get_or(&self.entry, "crate", "")
    }
    pub fn lock(&self) -> Option<String> {
        get_s(&self.entry, "lock").filter(|x| !x.is_empty())
    }
    pub fn manifest(&self) -> Option<String> {
        get_s(&self.entry, "manifest").filter(|x| !x.is_empty())
    }
    pub fn pin(&self) -> String {
        get_or(&self.entry, "pin", "exact")
    }
}

/// Check every [[requires]] entry before any edit.
pub fn required_crates(root: &Path, cfg: &Config, ctx: &Ctx, online: bool) -> Result<Vec<Required>> {
    let mut res = vec![];
    for r in crate::config::tables(cfg.get("requires")) {
        let Some(name) = get_s(r, "crate").filter(|x| !x.is_empty()) else {
            bail!("[[requires]] entry without crate");
        };
        let ver = fill(&get_or(r, "version", "{version}"), ctx, false);
        parse_version(&ver)?;
        let manifest = get_s(r, "manifest").filter(|x| !x.is_empty());
        if let Some(rel) = &manifest {
            let p = root.join(rel);
            if !p.is_file() {
                bail!("[[requires]] {name}: no {rel}");
            }
            check_required_manifest(&py::read_text(&p)?, &name, rel)?;
        }
        for rel in ["Cargo.toml", ".cargo/config.toml", ".cargo/config"] {
            let p = root.join(rel);
            if Some(rel) != get_s(r, "manifest").as_deref() && p.is_file() {
                check_no_override(&py::read_text(&p)?, &name, rel)?;
            }
        }
        if let Some(lock) = get_s(r, "lock").filter(|x| !x.is_empty()) {
            if !root.join(&lock).is_file() {
                bail!("[[requires]] {name}: no {lock}");
            }
        }
        let mut cksum = None;
        if online {
            let entries = crates_index_entries(&name)?;
            let Some(hit) = entries.iter().find(|e| e.get("vers").and_then(Json::as_str) == Some(ver.as_str())) else {
                bail!("{name} {ver} is not on crates.io; release and publish it first (lockstep)");
            };
            if hit.get("yanked").map(json_truthy).unwrap_or(false) {
                bail!("{name} {ver} is yanked on crates.io");
            }
            cksum = hit.get("cksum").and_then(Json::as_str).map(str::to_string);
        }
        res.push(Required { entry: r.clone(), version: ver, cksum });
    }
    Ok(res)
}

fn json_truthy(v: &Json) -> bool {
    match v {
        Json::Null => false,
        Json::Bool(b) => *b,
        Json::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(true),
        Json::String(s) => !s.is_empty(),
        Json::Array(a) => !a.is_empty(),
        Json::Object(o) => !o.is_empty(),
    }
}

/// Cargo.lock must resolve the crate to exactly `ver` from crates.io with the index checksum.
pub fn verify_required_lock(root: &Path, r: &Required, ver: &str, cksum: Option<&str>) -> Result<()> {
    let rel = r.lock().unwrap_or_default();
    let name = r.krate();
    let pkgs = lock_packages(&py::read_text(&root.join(&rel))?);
    let got: Vec<&HashMap<String, String>> = pkgs.iter().filter(|p| p.get("name") == Some(&name)).collect();
    if got.len() != 1 {
        bail!("{rel}: expected one {name} entry, found {}", got.len());
    }
    let p = got[0];
    if p.get("version").map(String::as_str) != Some(ver) {
        bail!("{rel}: {name} is {}, expected {ver}", py::str_opt(p.get("version").map(String::as_str)));
    }
    if p.get("source").map(String::as_str) != Some(CRATES_IO_SOURCE) {
        bail!("{rel}: {name} source is {}, expected crates.io", py::repr_opt(p.get("source").map(String::as_str)));
    }
    if let Some(ck) = cksum.filter(|c| !c.is_empty()) {
        if p.get("checksum").map(String::as_str) != Some(ck) {
            bail!("{rel}: {name} {ver} checksum {} does not match crates.io {ck}", py::str_opt(p.get("checksum").map(String::as_str)));
        }
    }
    Ok(())
}

fn spec_version(spec: &str) -> Option<String> {
    let s = py::strip(spec);
    if s.starts_with('"') {
        return Some(s.trim_matches('"').to_string());
    }
    static V: LazyLock<Regex> = LazyLock::new(|| rx(r#"(?m)(?:^|[{,\s])version\s*=\s*"([^"]*)""#));
    V.captures(s).map(|c| c[1].to_string())
}

fn release_key(v: &str) -> Result<([u64; 3], usize)> {
    static K: LazyLock<Regex> = LazyLock::new(|| rx(r"^\d+(?:\.\d+){0,2}"));
    let m = K.find(py::strip(v)).ok_or_else(|| err!("bad version requirement {}", py::repr(v)))?;
    let nums: Vec<u64> = m.as_str().split('.').map(|x| x.parse().unwrap_or(0)).collect();
    let mut k = [0u64; 3];
    k[..nums.len()].copy_from_slice(&nums);
    Ok((k, nums.len()))
}

/// Whether a Cargo version requirement admits `ver`.
pub fn req_admits(req: &str, ver: &str) -> Result<bool> {
    let (a, b, c, _, _) = parse_version(ver)?;
    let want = [a, b, c];
    let vpre = is_prerelease(ver)?;
    static PART: LazyLock<Regex> = LazyLock::new(|| rx(r"^(=|\^|~|>=|<=|>|<)?\s*(.+)$"));
    for part in req.split(',').map(py::strip).filter(|p| !p.is_empty()) {
        let Some(m) = PART.captures(part) else { continue };
        let mut op = m.get(1).map(|x| x.as_str()).unwrap_or("^").to_string();
        let mut v = py::strip(&m[2]).to_string();
        if v == "*" {
            continue;
        }
        if let Some(stem) = v.strip_suffix(".*") {
            op = if v.matches('.').count() == 2 { "~" } else { "^" }.to_string();
            v = stem.to_string();
        }
        if v.contains('-') || vpre {
            if !["=", "^", "~", ">=", "<="].contains(&op.as_str()) || v.split('+').next().unwrap_or("") != ver {
                return Ok(false);
            }
            continue;
        }
        let (key, n) = release_key(&v)?;
        let ok = match op.as_str() {
            "=" => want[..n] == key[..n],
            ">=" => want >= key,
            ">" => {
                if n == 3 {
                    want > key
                } else {
                    want[..n] > key[..n]
                }
            }
            "<" => want < key,
            "<=" => {
                if n == 3 {
                    want <= key
                } else {
                    want[..n] <= key[..n]
                }
            }
            "~" => {
                let k = n.min(2);
                want >= key && want[..k] == key[..k]
            }
            _ => {
                let lead = key[..n].iter().position(|x| *x != 0).unwrap_or(n - 1);
                want >= key && want[..=lead] == key[..=lead]
            }
        };
        if !ok {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The version comparison a cut makes, without crates.io (validate and --dry-run).
pub fn check_requires_offline(root: &Path, reqs: &[Required]) -> Result<Vec<String>> {
    let mut notes = vec![];
    for r in reqs {
        let (name, pin, ver) = (r.krate(), r.pin(), r.version.clone());
        if let (Some(rel), true) = (r.manifest(), pin == "none") {
            for (_, _, spec) in dependency_specs(&py::read_text(&root.join(&rel))?, &name) {
                if let Some(req) = spec_version(&spec) {
                    if !req_admits(&req, &ver)? {
                        bail!(
                            "{rel}: {name} asks for {}, which does not admit [[requires]] {ver}; update release.toml or the manifest",
                            py::repr(&req)
                        );
                    }
                }
            }
        }
        let Some(rel) = r.lock() else { continue };
        let pkgs = lock_packages(&py::read_text(&root.join(&rel))?);
        let got: Vec<&HashMap<String, String>> = pkgs.iter().filter(|p| p.get("name") == Some(&name)).collect();
        if pin == "none" {
            if let Err(e) = verify_required_lock(root, r, &ver, None) {
                bail!(
                    "{e} ([[requires]] with pin = \"none\": the lock must already match; run `cargo update -p {name} --precise {ver}` or update release.toml)"
                );
            }
            notes.push(format!("{name}: {rel} has {ver} from crates.io"));
            continue;
        }
        if got.len() != 1 {
            bail!("{rel}: expected one {name} entry, found {}", got.len());
        }
        let have = got[0].get("version").cloned().unwrap_or_default();
        if parse_version(&have)? > parse_version(&ver)? {
            bail!("{rel}: {name} is {have}; [[requires]] {ver} would downgrade it");
        }
        notes.push(format!("{name}: {rel} has {have}{}", if have == ver { String::new() } else { format!("; the cut moves it to {ver}") }));
    }
    Ok(notes)
}

pub fn plan_requires(plan: &mut Plan, reqs: &[Required]) -> Result<()> {
    for r in reqs {
        if let (Some(rel), false) = (r.manifest(), r.pin() == "none") {
            let text = plan.read(&rel)?;
            let pinned = pin_required(&text, &r.krate(), &r.version, &rel, r.pin() == "exact")?;
            plan.put(&rel, pinned)?;
        }
    }
    Ok(())
}

pub fn lock_update_cmd(r: &Required, ver: &str) -> Vec<String> {
    let mut cmd = vec![tool("WEIRDNET_RELEASE_CARGO", "cargo"), "update".into(), "-p".into(), r.krate(), "--precise".into(), ver.into()];
    if let Some(m) = r.manifest() {
        cmd.push("--manifest-path".into());
        cmd.push(m);
    }
    cmd
}

/// One [crates] publish entry: (path, name, version, action, reason).
pub type CratePlan = (String, String, String, String, String);

pub fn crate_plan(root: &Path, cfg: &Config, tag: &str, prev_tag: Option<&str>, edits: Option<&IndexMap<String, Edit>>) -> Result<Vec<CratePlan>> {
    let ws_path = root.join("Cargo.toml");
    let ws = if ws_path.is_file() { py::read_text(&ws_path)? } else { String::new() };
    let mut ws_ver = table_version(&ws, "workspace.package");
    let edits = edits.filter(|e| !e.is_empty());
    let mut res = vec![];
    let publish = cfg.sub("crates").map(|c| strs(c.get("publish"))).unwrap_or_default();
    for rel in publish {
        let mf = root.join(&rel).join("Cargo.toml");
        if !mf.is_file() {
            bail!("[crates] {rel}: no Cargo.toml");
        }
        let mut t = py::read_text(&mf)?;
        if let Some(ed) = edits {
            if let Some((_, Some(n))) = ed.get(&py::join(&[&rel, "Cargo.toml"])) {
                t = n.clone();
            }
            if !ws.is_empty() {
                let wst = match ed.get("Cargo.toml") {
                    Some((_, Some(n))) => n.clone(),
                    _ => ws.clone(),
                };
                ws_ver = table_version(&wst, "workspace.package");
            }
        }
        let name = package_name(&t);
        let mut ver = table_version(&t, "package");
        if ver.as_deref() == Some("workspace") {
            ver = ws_ver.clone();
        }
        let (name_s, ver_s) = (py::str_opt(name.as_deref()), py::str_opt(ver.as_deref()));
        if !publish_flag(&t) {
            res.push((rel, name_s, ver_s, "skip".into(), "publish = false".into()));
            continue;
        }
        let changed = match prev_tag {
            Some(p) => !git_try(root, &["diff", "--quiet", p, tag, "--", &rel])?.ok(),
            None => true,
        };
        let have = crates_index(&name_s)?;
        if ver.as_ref().is_some_and(|v| have.contains(v)) {
            let note = match (changed, prev_tag) {
                (true, Some(p)) => format!(" (changed since {p}: bump its version)"),
                _ => String::new(),
            };
            res.push((rel, name_s, ver_s, "skip".into(), format!("already on crates.io{note}")));
        } else {
            let why = format!("{ver_s} not on crates.io yet");
            res.push((rel, name_s, ver_s, "publish".into(), why));
        }
    }
    Ok(res)
}

pub fn publish_crates(
    root: &Path,
    cfg: &Config,
    env: &HashMap<String, String>,
    tag: &str,
    prev_tag: Option<&str>,
    dry: bool,
    yes: bool,
) -> Result<()> {
    let plan = crate_plan(root, cfg, tag, prev_tag, None)?;
    if plan.is_empty() {
        return Ok(());
    }
    let cargo = tool("WEIRDNET_RELEASE_CARGO", "cargo");
    let todo: Vec<&CratePlan> = plan.iter().filter(|p| p.3 == "publish").collect();
    for (_, name, ver, act, why) in &plan {
        out!("{}crate {name} {ver}: {act} ({why})", if dry { "[dry-run] " } else { "" });
    }
    if todo.is_empty() || dry {
        for (rel, ..) in &todo {
            out!("[dry-run] {cargo} publish --locked --manifest-path {rel}/Cargo.toml");
        }
        return Ok(());
    }
    let list: Vec<String> = todo.iter().map(|p| format!("{} {}", p.1, p.2)).collect();
    if !confirm(&format!("publish {} to crates.io?", list.join(", ")), yes)? {
        bail!("crates.io publish declined; run `{} crates --tag {tag}` later", crate::PROG);
    }
    for (rel, name, ver, ..) in todo {
        out!("publish {name} {ver}");
        let mut c = Command::new(&cargo);
        c.args(["publish", "--locked", "--manifest-path", &format!("{rel}/Cargo.toml")]).current_dir(root).env_clear().envs(env);
        if crate::proc::status(&mut c)? != 0 {
            bail!("cargo publish {name} failed; the release is pushed. Fix it and run `{} crates --tag {tag}`", crate::PROG);
        }
    }
    Ok(())
}

/// Dry-run view of crates.io: changes measured from the previous tag to HEAD, at the bumped
/// versions.
pub fn publish_crates_preview(root: &Path, cfg: &Config, prev_tag: Option<&str>, edits: Option<&IndexMap<String, Edit>>) -> Result<()> {
    for (_, name, ver, act, why) in crate_plan(root, cfg, "HEAD", prev_tag, edits)? {
        out!("[dry-run] crate {name} {ver}: {act} ({why})");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn req_admits_like_cargo() {
        let yes = [
            ("1.2.3", "1.2.3"),
            ("1.2", "1.9.0"),
            ("^0.4.3", "0.4.9"),
            ("0.4", "0.4.0"),
            ("~1.2.3", "1.2.9"),
            ("=1.2.3", "1.2.3"),
            (">=1, <2", "1.5.0"),
            ("1.*", "1.7.0"),
            ("*", "5.0.0"),
            ("0.0.3", "0.0.3"),
            ("=1.2", "1.2.7"),
            ("1.0.0-rc.1", "1.0.0-rc.1"),
        ];
        let no = [
            ("=1.2.3", "1.2.2"),
            ("0.4.3", "0.4.2"),
            ("0.4", "0.5.0"),
            ("~1.2.3", "1.3.0"),
            (">=1, <2", "2.0.0"),
            ("0.0.3", "0.0.4"),
            ("1", "2.0.0"),
            ("1.0", "1.0.0-rc.1"),
            ("1.2.*", "1.3.0"),
        ];
        for (r, v) in yes {
            assert!(req_admits(r, v).unwrap(), "{r} {v}");
        }
        for (r, v) in no {
            assert!(!req_admits(r, v).unwrap(), "{r} {v}");
        }
    }

    #[test]
    fn specs_and_pin() {
        let t =
            "[package]\nname = \"x\"\n\n[dependencies]\nfoo = \"1\"\nfoobar = \"2\"\n\n[dev-dependencies.foo]\nversion = \"1\"\nfeatures = [\"a\"]\n";
        assert_eq!(dependency_specs(t, "foo").len(), 2);
        let out = pin_required(t, "foo", "1.4.0", "x", true).unwrap();
        assert!(out.contains("foo = \"=1.4.0\""));
        assert!(out.contains("foobar = \"2\""));
        assert!(out.contains("version = \"=1.4.0\"\nfeatures"));
    }

    #[test]
    fn sources_other_than_crates_io_are_refused() {
        for dep in [r#"{ path = "../foo" }"#, r#"{ version = "1", git = "https://x" }"#, r#"{ version = "1", registry = "r" }"#] {
            assert!(check_required_manifest(&format!("[dependencies]\nfoo = {dep}\n"), "foo", "Cargo.toml").is_err());
        }
        assert!(check_required_manifest("[dependencies]\nbar = \"1\"\n", "foo", "Cargo.toml").is_err());
        check_required_manifest("[dependencies]\nfoo = { version = \"1\", features = [\"path\"] }\n", "foo", "Cargo.toml").unwrap();
    }
}
