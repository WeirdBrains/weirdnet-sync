//! TAUR: reading PKGBUILDs, .SRCINFO, recipe checks, the upload archive and publishing.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;
use toml::Table;

use crate::config::{CONFIG, Config, apply_env, get_or, get_s, strs, truthy};
use crate::error::Result;
use crate::proc::{capture, confirm, hook_env, run_cmds, status, tool};
use crate::tarball::{Entry, Kind, gzip, tar};
use crate::version::{Ctx, ctx as mkctx, fill, parse_version, pkgver, version_ctx};
use crate::{bail, err, http, out, py};

fn rx(p: &str) -> Regex {
    Regex::new(p).unwrap()
}

const SUMS: [&str; 8] = ["cksums", "md5sums", "sha1sums", "sha224sums", "sha256sums", "sha384sums", "sha512sums", "b2sums"];
const BASE_FIELDS: [&str; 22] = [
    "pkgdesc",
    "pkgver",
    "pkgrel",
    "epoch",
    "url",
    "install",
    "changelog",
    "arch",
    "groups",
    "license",
    "checkdepends",
    "makedepends",
    "depends",
    "optdepends",
    "provides",
    "conflicts",
    "replaces",
    "noextract",
    "options",
    "backup",
    "source",
    "validpgpkeys",
];
const ARCH_FIELDS: [&str; 8] = ["source", "provides", "conflicts", "depends", "replaces", "optdepends", "makedepends", "checkdepends"];

static HEX64: LazyLock<Regex> = LazyLock::new(|| rx(r"^[0-9a-f]{64}$"));
static SOURCE_KEY: LazyLock<Regex> = LazyLock::new(|| rx(r"^source(_\w+)?$"));
static SHA_KEY: LazyLock<Regex> = LazyLock::new(|| rx(r"^sha256sums(_\w+)?$"));

/// A PKGBUILD value: a scalar or an array.
#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Str(String),
    List(Vec<String>),
}

impl Val {
    /// Python iteration: an array's items or a string's characters.
    pub fn items(&self) -> Vec<String> {
        match self {
            Val::Str(s) => s.chars().map(|c| c.to_string()).collect(),
            Val::List(l) => l.clone(),
        }
    }
    /// Python `str()`.
    pub fn show(&self) -> String {
        match self {
            Val::Str(s) => s.clone(),
            Val::List(l) => py::repr_list(l),
        }
    }
    pub fn repr(&self) -> String {
        match self {
            Val::Str(s) => py::repr(s),
            Val::List(l) => py::repr_list(l),
        }
    }
    fn is_empty(&self) -> bool {
        match self {
            Val::Str(s) => s.is_empty(),
            Val::List(l) => l.is_empty(),
        }
    }
}

pub type Vals = IndexMap<String, Val>;

fn repr_opt(v: Option<&Val>) -> String {
    v.map(Val::repr).unwrap_or_else(|| "None".into())
}

fn words(s: &str) -> Result<Vec<(String, bool)>> {
    let mut res = vec![];
    let b: Vec<(usize, char)> = s.char_indices().collect();
    let mut i = 0;
    while i < b.len() {
        let c = b[i].1;
        if py::is_space(c) {
            i += 1;
        } else if c == '#' {
            while i < b.len() && b[i].1 != '\n' {
                i += 1;
            }
        } else if c == '\'' || c == '"' {
            let Some(j) = (i + 1..b.len()).find(|&j| b[j].1 == c) else {
                let rest: String = b[i..].iter().take(40).map(|x| x.1).collect();
                bail!("PKGBUILD: unterminated quote in {}", py::repr(&rest));
            };
            res.push((b[i + 1..j].iter().map(|x| x.1).collect(), c == '"'));
            i = j + 1;
        } else {
            let mut j = i;
            while j < b.len() && !py::is_space(b[j].1) {
                j += 1;
            }
            res.push((b[i..j].iter().map(|x| x.1).collect(), true));
            i = j;
        }
    }
    Ok(res)
}

fn strip_quoted(s: &str) -> String {
    static Q: LazyLock<Regex> = LazyLock::new(|| rx(r#"'[^']*'|"[^"]*""#));
    Q.replace_all(s, "").into_owned()
}

fn close_paren(s: &str) -> Result<usize> {
    let mut q: Option<char> = None;
    for (k, c) in s.char_indices() {
        if let Some(qq) = q {
            if c == qq {
                q = None;
            }
        } else if c == '\'' || c == '"' {
            q = Some(c);
        } else if c == ')' {
            return Ok(k);
        }
    }
    bail!("PKGBUILD: unterminated array")
}

/// Top-level literal assignments of a PKGBUILD, with $var / ${var} expanded; functions skipped.
pub fn parse_pkgbuild(text: &str) -> Result<Vals> {
    static ASSIGN: LazyLock<Regex> = LazyLock::new(|| rx(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$"));
    static VAR: LazyLock<Regex> = LazyLock::new(|| rx(r"\$\{(\w+)\}|\$(\w+)"));
    let mut vals: Vals = IndexMap::new();
    let lines = py::splitlines(text, false);
    let expand = |vals: &Vals, v: &str, dq: bool| -> String {
        if !dq {
            return v.to_string();
        }
        VAR.replace_all(v, |c: &regex::Captures| {
            let k = c.get(1).or(c.get(2)).unwrap().as_str();
            match vals.get(k) {
                Some(Val::List(l)) => l.join(" "),
                Some(Val::Str(s)) => s.clone(),
                None => String::new(),
            }
        })
        .into_owned()
    };
    let mut i = 0;
    while i < lines.len() {
        let Some(m) = ASSIGN.captures(lines[i]) else {
            i += 1;
            continue;
        };
        let (name, rest) = (m[1].to_string(), m[2].to_string());
        if let Some(body0) = rest.strip_prefix('(') {
            let mut body = body0.to_string();
            while !strip_quoted(&body).contains(')') {
                i += 1;
                if i >= lines.len() {
                    bail!("PKGBUILD: unterminated array {name}");
                }
                body.push('\n');
                body.push_str(lines[i]);
            }
            let body = &body[..close_paren(&body)?];
            let list = words(body)?.into_iter().map(|(w, dq)| expand(&vals, &w, dq)).collect();
            vals.insert(name, Val::List(list));
        } else {
            let ws = words(&rest)?;
            let v = match ws.first() {
                Some((w, dq)) => expand(&vals, w, *dq),
                None => String::new(),
            };
            vals.insert(name, Val::Str(v));
        }
        i += 1;
    }
    Ok(vals)
}

/// .SRCINFO for a single-package PKGBUILD, as makepkg --printsrcinfo prints it.
pub fn srcinfo(text: &str) -> Result<String> {
    let v = parse_pkgbuild(text)?;
    let name = match v.get("pkgname") {
        Some(Val::Str(s)) if !s.is_empty() => s.clone(),
        _ => bail!("PKGBUILD has no single pkgname"),
    };
    let base = v.get("pkgbase").map(Val::show).unwrap_or_else(|| name.clone());
    let mut res = vec![format!("pkgbase = {base}")];
    for f in BASE_FIELDS.iter().chain(SUMS.iter()) {
        let Some(x) = v.get(*f) else { continue };
        if x.is_empty() {
            continue;
        }
        let items = match x {
            Val::List(l) => l.clone(),
            Val::Str(s) => vec![s.clone()],
        };
        for item in items {
            res.push(format!("\t{f} = {item}"));
        }
    }
    let arches = match v.get("arch") {
        Some(Val::List(l)) => l.clone(),
        Some(Val::Str(s)) => vec![s.clone()],
        None => vec![],
    };
    for ar in arches {
        for f in ARCH_FIELDS.iter().chain(SUMS.iter()) {
            if let Some(x) = v.get(&format!("{f}_{ar}")) {
                for item in x.items() {
                    res.push(format!("\t{f}_{ar} = {item}"));
                }
            }
        }
    }
    res.extend([String::new(), format!("pkgname = {name}"), String::new()]);
    Ok(res.join("\n"))
}

/// makepkg --printsrcinfo when asked for (or 'auto' and on PATH), else the built-in generator.
pub fn make_srcinfo(pkgdir: &Path, mode: &str) -> Result<String> {
    let text = py::read_text(&pkgdir.join("PKGBUILD"))?;
    let mk = tool("WEIRDNET_RELEASE_MAKEPKG", "makepkg");
    if mode == "makepkg" || (mode == "auto" && py::which(&mk).is_some()) {
        let r = capture(Command::new(&mk).arg("--printsrcinfo").current_dir(pkgdir), None)?;
        if !r.ok() || py::strip(&r.stdout).is_empty() {
            bail!("makepkg --printsrcinfo failed in {}: {}", py::display(pkgdir), py::head(py::strip(&r.stderr), 300));
        }
        return Ok(r.stdout);
    }
    srcinfo(&text)
}

/// Problems with the recipe for VERSION (empty when it can be uploaded).
pub fn taur_check(version: &str, pkgdir: &Path, pkg: &Table) -> Result<Vec<String>> {
    let path = pkgdir.join("PKGBUILD");
    let text = match py::try_read_text(&path) {
        Ok(t) => t,
        Err(e) => return Ok(vec![format!("missing PKGBUILD: {}", py::os_error(&e, &path))]),
    };
    let v = parse_pkgbuild(&text)?;
    let mut errs = vec![];
    if let Some(name) = get_s(pkg, "name").filter(|x| !x.is_empty()) {
        if v.get("pkgname") != Some(&Val::Str(name.clone())) {
            errs.push(format!("PKGBUILD pkgname is {}, not {}", repr_opt(v.get("pkgname")), py::repr(&name)));
        }
    }
    let want_ver = pkgver(version)?;
    if v.get("pkgver") != Some(&Val::Str(want_ver.clone())) {
        errs.push(format!("PKGBUILD pkgver is {}, not {}", repr_opt(v.get("pkgver")), py::repr(&want_ver)));
    }
    let pkgrel = v.get("pkgrel").map(Val::show).unwrap_or_default();
    if pkgrel.is_empty() || !pkgrel.chars().all(|c| c.is_ascii_digit()) {
        errs.push(format!("PKGBUILD pkgrel {} is not a number", repr_opt(v.get("pkgrel"))));
    }
    let sums: Vec<&String> = v.keys().filter(|k| SHA_KEY.is_match(k)).collect();
    if sums.is_empty() {
        errs.push("PKGBUILD has no sha256sums".into());
    }
    for k in sums {
        let items = v[k].items();
        if items.is_empty() || !items.iter().all(|s| HEX64.is_match(s)) {
            errs.push(format!("{k} {} is not all real sha256 (SKIP and placeholders can't be published)", v[k].repr()));
        }
    }
    let mut c = mkctx(&[("version", version)]);
    version_ctx(version, &mut c)?;
    let want = fill(&get_or(pkg, "source_contains", "v{version}"), &c, false);
    for k in v.keys().filter(|k| SOURCE_KEY.is_match(k)) {
        for s in v[k].items() {
            if s.contains("://") && !s.contains(&want) {
                errs.push(format!("{k} {} is not {want}'s", py::repr(&s)));
            }
        }
    }
    if pkg.get("require_maintainer").map(|x| truthy(Some(x))).unwrap_or(true) {
        static MAINT: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^# Maintainer:\s*(.*)$"));
        let ok = match MAINT.captures(&text) {
            Some(m) => !py::strip(&m[1]).is_empty() && !m[1].to_lowercase().contains("placeholder"),
            None => false,
        };
        if !ok {
            errs.push("the # Maintainer: line is missing or a placeholder".into());
        }
    }
    if get_or(pkg, "srcinfo", "committed") == "committed" {
        match py::try_read_text(&pkgdir.join(".SRCINFO")) {
            Err(_) => errs.push(format!(".SRCINFO is missing (run {} taur-srcinfo)", crate::PROG)),
            Ok(have) => {
                let generated = make_srcinfo(pkgdir, &get_or(pkg, "srcinfo_tool", "auto"))?;
                if have != generated {
                    errs.push(format!(".SRCINFO doesn't match the PKGBUILD (run {} taur-srcinfo)", crate::PROG));
                }
            }
        }
    }
    Ok(errs)
}

/// NAME-VERSION-taur.tar.gz with NAME/PKGBUILD, NAME/.SRCINFO and any install/extra files
/// the PKGBUILD names locally; fixed mtimes and owners (reproducible).
pub fn taur_pack(pkgdir: &Path, out_dir: &Path, version: &str, srcinfo_text: Option<&str>) -> Result<(PathBuf, Vec<String>)> {
    let text = py::read_text(&pkgdir.join("PKGBUILD"))?;
    let v = parse_pkgbuild(&text)?;
    let base = v.get("pkgname").map(Val::show).ok_or_else(|| err!("PKGBUILD has no pkgname"))?;
    let info = match srcinfo_text {
        Some(t) => t.to_string(),
        None => py::read_text(&pkgdir.join(".SRCINFO"))?,
    };
    let mut files: Vec<(String, Vec<u8>)> = vec![("PKGBUILD".into(), text.clone().into_bytes()), (".SRCINFO".into(), info.into_bytes())];
    let mut extra: Vec<String> = vec![];
    if let Some(Val::Str(i)) = v.get("install") {
        if !i.is_empty() {
            extra.push(i.clone());
        }
    }
    for k in v.keys().filter(|k| SOURCE_KEY.is_match(k)) {
        extra.extend(v[k].items().into_iter().filter(|s| !s.contains("://") && pkgdir.join(s).is_file()));
    }
    for n in extra {
        if n != "PKGBUILD" && n != ".SRCINFO" {
            let p = pkgdir.join(&n);
            let data = std::fs::read(&p).map_err(|e| err!("{}", py::os_error(&e, &p)))?;
            files.push((n, data));
        }
    }
    let ver = match v.get("pkgver") {
        Some(x) if !x.is_empty() => x.show(),
        _ => version.to_string(),
    };
    let res = out_dir.join(format!("{base}-{ver}-taur.tar.gz"));
    let mut entries = vec![Entry { name: base.clone(), kind: Kind::Dir, mode: 0o755, data: vec![] }];
    for (n, data) in &files {
        if data.len() > 256 * 1024 {
            bail!("{n} is over TAUR's 256 KiB file limit");
        }
        entries.push(Entry { name: format!("{base}/{n}"), kind: Kind::File, mode: 0o644, data: data.clone() });
    }
    std::fs::write(&res, gzip(&tar(&entries))).map_err(|e| err!("{}", py::os_error(&e, &res)))?;
    Ok((res, files.into_iter().map(|f| f.0).collect()))
}

/// Download each PKGBUILD source and compare its sha256.
pub fn verify_sources(pkgdir: &Path, fetch: &dyn Fn(&str) -> std::result::Result<String, String>) -> Result<Vec<String>> {
    let v = parse_pkgbuild(&py::read_text(&pkgdir.join("PKGBUILD"))?)?;
    let mut errs = vec![];
    for k in v.keys().filter(|k| SOURCE_KEY.is_match(k)) {
        let sk = k.replacen("source", "sha256sums", 1);
        let srcs = v.get(k).map(Val::items).unwrap_or_default();
        let sums = v.get(&sk).map(Val::items).unwrap_or_default();
        for (s, want) in srcs.iter().zip(sums.iter()) {
            let url = s.split_once("::").map(|x| x.1).unwrap_or(s);
            if !url.contains("://") {
                continue;
            }
            match fetch(url) {
                Err(e) => errs.push(format!("can't download {url}: {e}")),
                Ok(got) if &got != want => errs.push(format!("{url}: sha256 {got}, the PKGBUILD says {want}")),
                Ok(_) => {}
            }
        }
    }
    Ok(errs)
}

pub fn github_slug(root: &Path) -> Result<Option<String>> {
    static SLUG: LazyLock<Regex> =
        LazyLock::new(|| rx(r"^(?:git@github\.com:|ssh://git@github\.com/|https://github\.com/)([\w.-]+)/([\w.-]+?)(?:\.git)?/?$"));
    let r = crate::proc::git_try(root, &["config", "--get", "remote.origin.url"])?;
    let url = py::strip(&r.stdout);
    Ok(SLUG.captures(url).map(|c| format!("{}/{}", &c[1], &c[2])))
}

/// Private repositories are never published to TAUR: gh must say PUBLIC.
pub fn confirm_public(root: &Path) -> Result<String> {
    let Some(slug) = github_slug(root)? else {
        bail!("origin is not a GitHub repository; can't confirm it is public");
    };
    let gh = tool("WEIRDNET_RELEASE_GH", "gh");
    let r = capture(Command::new(&gh).args(["repo", "view", &slug, "--json", "visibility", "--jq", ".visibility"]), None)?;
    let vis = py::strip(&r.stdout).to_string();
    if !r.ok() || vis != "PUBLIC" {
        let why = if !vis.is_empty() {
            vis
        } else if !py::strip(&r.stderr).is_empty() {
            py::head(py::strip(&r.stderr), 200).to_string()
        } else {
            "no answer".into()
        };
        bail!("{slug} is not confirmed PUBLIC ({why}); private repositories are not published to TAUR");
    }
    Ok(slug)
}

pub fn taur_version(taurctl: &str, name: &str) -> Option<String> {
    let r = capture(Command::new(taurctl).args(["info", name, "--json"]), None).ok()?;
    let j: serde_json::Value = serde_json::from_str(&r.stdout).ok()?;
    let first = j.get("results")?.as_array()?.first()?;
    match first.get("Version")? {
        serde_json::Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

pub struct TaurArgs {
    pub version: String,
    pub package: Option<String>,
    pub dry_run: bool,
    pub yes: bool,
    pub no_verify_sources: bool,
    pub taurctl: Option<String>,
}

pub fn taur(a: &TaurArgs, root: &Path, config: Option<&str>) -> Result<i32> {
    let cfg: Config = crate::config::load_config(root, config)?;
    let env = apply_env(&cfg);
    let Some(tc) = cfg.sub("taur") else {
        bail!("{CONFIG} has no [taur] table (this project does not publish to TAUR)");
    };
    let version = a.version.trim_start_matches('v').to_string();
    parse_version(&version)?;
    let dry = a.dry_run;
    let d = if dry { "[dry-run] " } else { "" };
    let mut pkgs = crate::config::tables(tc.get("packages"));
    if let Some(want) = &a.package {
        pkgs.retain(|p| get_s(p, "name").as_deref() == Some(want.as_str()));
        if pkgs.is_empty() {
            bail!("no [[taur.packages]] named {want}");
        }
    }
    let org = get_or(tc, "org", "WeirdBrains");
    let taurctl = a.taurctl.clone().unwrap_or_else(|| tool("TAURCTL", "taurctl"));
    let mut ctx: Ctx = mkctx(&[("version", &version), ("tag", &format!("{}{version}", cfg.tag_prefix())), ("project", &cfg.project())]);
    version_ctx(&version, &mut ctx)?;
    for pkg in pkgs {
        let pname = get_or(pkg, "name", "pkg");
        let work = tempfile::Builder::new().prefix(&format!("taur-{pname}-")).tempdir().map_err(|e| err!("{e}"))?;
        ctx.insert("work".into(), work.path().to_string_lossy().into_owned());
        let henv = hook_env(&env, &ctx, dry);
        let shown_name = py::str_opt(get_s(pkg, "name").as_deref());
        if let Some(command) = get_s(pkg, "command").filter(|c| !c.is_empty()) {
            // A project-specific publisher (it does its own checks, upload and verification).
            let flag = if dry { format!(" {}", get_or(pkg, "dry_run_flag", "--dry-run")) } else { String::new() };
            let cmd = format!("{}{flag}", fill(&command, &ctx, false));
            out!("{shown_name}: delegated to {cmd}");
            let mut c = Command::new("bash");
            c.arg("-c").arg(&cmd).current_dir(root).env_clear().envs(&henv);
            if status(&mut c)? != 0 {
                bail!("{cmd} failed");
            }
            continue;
        }
        if tc.get("require_public").map(|x| truthy(Some(x))).unwrap_or(true) {
            let slug = confirm_public(root)?;
            out!("{slug} is public");
        }
        run_cmds(root, &strs(pkg.get("prepare")), &ctx, &henv, "prepare", false)?;
        let dir = fill(&get_or(pkg, "dir", ""), &ctx, false);
        let pkgdir = if Path::new(&dir).is_absolute() { PathBuf::from(&dir) } else { root.join(&dir) };
        let text =
            if get_or(pkg, "srcinfo", "committed") == "generate" { Some(make_srcinfo(&pkgdir, &get_or(pkg, "srcinfo_tool", "auto"))?) } else { None };
        let errs = taur_check(&version, &pkgdir, pkg)?;
        if !errs.is_empty() {
            bail!("{shown_name} recipe not ready:\n  {}", errs.join("\n  "));
        }
        let rel = match py::norm(&pkgdir).strip_prefix(py::norm(root)) {
            Ok(r) => py::display(r),
            Err(_) => py::display(&pkgdir),
        };
        out!("{shown_name} {version}: recipe ok ({rel})");
        if pkg.get("verify_sources").map(|x| truthy(Some(x))).unwrap_or(true) && !a.no_verify_sources {
            let errs = verify_sources(&pkgdir, &http::sha256_url)?;
            if !errs.is_empty() {
                bail!("release files don't match the PKGBUILD:\n  {}", errs.join("\n  "));
            }
            out!("release files match the PKGBUILD's sha256sums");
        }
        let (archive, names) = taur_pack(&pkgdir, work.path(), &version, text.as_deref())?;
        let aname = archive.file_name().unwrap().to_string_lossy().into_owned();
        out!("archive {aname}: {}", names.join(", "));
        if py::which(&taurctl).is_none() {
            bail!("{taurctl} not found: install taurctl (the taur package) first");
        }
        let who = capture(Command::new(&taurctl).arg("whoami"), None)?;
        if !who.ok() {
            let m = if who.stderr.is_empty() { &who.stdout } else { &who.stderr };
            bail!("taurctl is not signed in ({}); run: taurctl login NAME", py::head(py::strip(m), 200));
        }
        out!("taurctl: {}", py::strip(&who.stdout));
        let v = parse_pkgbuild(&py::read_text(&pkgdir.join("PKGBUILD"))?)?;
        let name = v.get("pkgname").map(Val::show).ok_or_else(|| err!("PKGBUILD has no pkgname"))?;
        let want = format!("{}-{}", pkgver(&version)?, v.get("pkgrel").map(Val::show).unwrap_or_default());
        let cur = taur_version(&taurctl, &name);
        if cur.as_deref() == Some(want.as_str()) {
            out!("TAUR already has {name} {want}; nothing to upload");
            continue;
        }
        let archive_s = archive.to_string_lossy().into_owned();
        if dry {
            let have = cur.as_deref().filter(|c| !c.is_empty()).unwrap_or("nothing");
            out!("{d}{taurctl} pkg upload {aname} --org {org} --yes  (TAUR has {have})");
            continue;
        }
        if !confirm(&format!("upload {name} {want} to TAUR (org {org})?"), a.yes)? {
            bail!("upload declined");
        }
        let up = capture(Command::new(&taurctl).args(["pkg", "upload", &archive_s, "--org", &org, "--yes"]), None)?;
        if !up.ok() {
            let m = if up.stderr.is_empty() { &up.stdout } else { &up.stderr };
            bail!("taurctl pkg upload failed: {}", py::head(py::strip(m), 400));
        }
        let got = taur_version(&taurctl, &name);
        if got.as_deref() != Some(want.as_str()) {
            bail!("uploaded, but TAUR reports {name} {}, not {}", py::repr_opt(got.as_deref()), py::repr(&want));
        }
        out!("TAUR has {name} {want}");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(s: &str) -> Table {
        s.parse().unwrap()
    }

    #[test]
    fn srcinfo_and_check() {
        let d = tempfile::tempdir().unwrap();
        let sha = "a".repeat(64);
        std::fs::write(
            d.path().join("PKGBUILD"),
            format!(
                "# Maintainer: Someone <s@example.com>\npkgname=demo-bin\npkgver=1.3.0\npkgrel=1\npkgdesc='Demo'\narch=('x86_64')\nurl='https://example.com'\nlicense=('MIT')\ninstall=demo.install\nsource_x86_64=(\"https://example.com/v${{pkgver}}/demo.tar.gz\")\nsha256sums_x86_64=('{sha}')\npackage() {{ :; }}\n"
            ),
        )
        .unwrap();
        std::fs::write(d.path().join("demo.install"), "post_install() { :; }\n").unwrap();
        let info = srcinfo(&std::fs::read_to_string(d.path().join("PKGBUILD")).unwrap()).unwrap();
        assert!(info.contains("\tsource_x86_64 = https://example.com/v1.3.0/demo.tar.gz"));
        assert!(info.contains("\tinstall = demo.install"));
        std::fs::write(d.path().join(".SRCINFO"), &info).unwrap();
        let p = pkg("srcinfo_tool = \"builtin\"");
        assert!(taur_check("1.3.0", d.path(), &p).unwrap().is_empty());
        assert!(taur_check("1.4.0", d.path(), &p).unwrap().iter().any(|e| e.contains("pkgver")));
        let (_, names) = taur_pack(d.path(), d.path(), "1.3.0", None).unwrap();
        assert_eq!(names, vec!["PKGBUILD", ".SRCINFO", "demo.install"]);
        let sha2 = sha.clone();
        assert!(verify_sources(d.path(), &move |_| Ok(sha2.clone())).unwrap().is_empty());
        assert!(!verify_sources(d.path(), &|_| Ok("b".repeat(64))).unwrap().is_empty());
    }

    #[test]
    fn srcinfo_follows_makepkg_order() {
        let text = "pkgname=x\npkgver=1.0.0\npkgrel=1\npkgdesc='d'\narch=('x86_64')\nurl='u'\nlicense=('MIT')\ndepends=('git')\nbackup=('etc/x.env')\noptions=('!strip')\ninstall=x.install\ndepends_x86_64=('glibc')\nprovides_x86_64=('y')\nsource=('https://e/v1.0.0/x.tgz')\nsha256sums=('SKIP')\n";
        let got: Vec<String> =
            srcinfo(text).unwrap().lines().filter(|l| l.contains(" = ")).map(|l| l.split(" = ").next().unwrap().trim().to_string()).collect();
        assert_eq!(
            got,
            vec![
                "pkgbase",
                "pkgdesc",
                "pkgver",
                "pkgrel",
                "url",
                "install",
                "arch",
                "license",
                "depends",
                "options",
                "backup",
                "source",
                "sha256sums",
                "provides_x86_64",
                "depends_x86_64",
                "pkgname"
            ]
        );
    }
}
