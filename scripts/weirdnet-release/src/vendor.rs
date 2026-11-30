//! `weirdnet-vendor`: copy this crate's source into a project (`PROJECT/scripts/weirdnet-release`)
//! or check a vendored copy. The copy is byte-identical, so `--check` is a plain compare, and the
//! project's release.toml pins `helpers = "X.Y.Z"`, which the tool checks against its version.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;

use crate::config::VERSION;
use crate::error::{ReleaseError, Result};
use crate::{bail, py};

pub const DEST: &str = "scripts/weirdnet-release";
/// The Python script a project vendored before the port.
pub const OLD_DEST: &str = "scripts/weirdnet_release.py";
const TOP: [&str; 4] = ["Cargo.toml", "Cargo.lock", ".gitignore", "run"];

/// The vendored file set, relative to the crate root, sorted.
pub fn file_set(src: &Path) -> Result<Vec<String>> {
    let mut out: BTreeSet<String> = TOP.iter().map(|s| s.to_string()).collect();
    for p in py::rglob(&src.join("src")) {
        if p.is_file() {
            let rel = p.strip_prefix(src).map_err(|e| ReleaseError(e.to_string()))?;
            out.insert(rel.to_string_lossy().into_owned());
        }
    }
    for f in &out {
        if !src.join(f).is_file() {
            bail!("{} is missing from {}", f, src.display());
        }
    }
    Ok(out.into_iter().collect())
}

/// Every file under a vendored copy except its build output.
fn present(dst: &Path) -> Vec<String> {
    let mut v = vec![];
    for p in py::rglob(dst) {
        let Ok(rel) = p.strip_prefix(dst) else { continue };
        let rel = rel.to_string_lossy().into_owned();
        if rel == "target" || rel.starts_with("target/") || !p.is_file() {
            continue;
        }
        v.push(rel);
    }
    v.sort();
    v
}

pub fn pinned(project: &Path) -> Result<Option<String>> {
    let cfg = project.join("release.toml");
    if !cfg.is_file() {
        return Ok(None);
    }
    let text = py::read_text(&cfg)?;
    let re = Regex::new(r#"(?m)^helpers\s*=\s*"([^"]+)""#).unwrap();
    Ok(re.captures(&text).map(|c| c[1].to_string()))
}

/// Problems with PROJECT's vendored copy (empty: up to date).
pub fn check(src: &Path, project: &Path, dest: &str) -> Result<Vec<String>> {
    let dst = project.join(dest);
    let shown = py::display(&dst);
    if !dst.is_dir() {
        return Ok(vec![format!("{shown} is missing")]);
    }
    let want = file_set(src)?;
    let have = present(&dst);
    let mut errs = vec![];
    for f in &want {
        match (fs::read(src.join(f)), fs::read(dst.join(f))) {
            (Ok(a), Ok(b)) if a == b => {}
            (Ok(_), Ok(_)) => errs.push(format!("{shown}/{f} differs")),
            (_, Err(_)) => errs.push(format!("{shown}/{f} is missing")),
            (Err(e), _) => bail!("{}", py::os_error(&e, &src.join(f))),
        }
    }
    for f in have.iter().filter(|f| !want.contains(f)) {
        errs.push(format!("{shown}/{f} is not part of the tool"));
    }
    if !errs.is_empty() {
        errs.push(format!("run weirdnet-vendor {}", py::display(project)));
    }
    if project.join(OLD_DEST).exists() {
        errs.push(format!("remove the old Python copy {}", py::display(&project.join(OLD_DEST))));
    }
    if let Some(p) = pinned(project)? {
        if p != VERSION {
            errs.push(format!("release.toml pins helpers {p}, the tool is {VERSION}"));
        }
    }
    Ok(errs)
}

/// Replace PROJECT's vendored copy with this source tree; the notes to print.
pub fn vendor(src: &Path, project: &Path, dest: &str) -> Result<Vec<String>> {
    let dst = project.join(dest);
    let io = |e: std::io::Error, p: &Path| ReleaseError(py::os_error(&e, p));
    let files = file_set(src)?;
    if dst.exists() {
        for f in present(&dst) {
            if !files.contains(&f) {
                let p = dst.join(&f);
                fs::remove_file(&p).map_err(|e| io(e, &p))?;
            }
        }
    }
    for f in &files {
        let to = dst.join(f);
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent).map_err(|e| io(e, parent))?;
        }
        fs::copy(src.join(f), &to).map_err(|e| io(e, &to))?;
    }
    // Drop directories the removals emptied (deepest first).
    let mut dirs: Vec<PathBuf> = py::rglob(&dst).into_iter().filter(|p| p.is_dir() && !p.starts_with(dst.join("target"))).collect();
    dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    for d in dirs {
        let _ = fs::remove_dir(d);
    }
    let mut notes = vec![format!("vendored weirdnet-release {VERSION} -> {}", py::display(&dst))];
    if pinned(project)?.as_deref() != Some(VERSION) {
        notes.push(format!("note: set helpers = \"{VERSION}\" in {}", py::display(&project.join("release.toml"))));
    }
    if project.join(OLD_DEST).exists() {
        notes.push(format!("note: remove the old Python copy {}", py::display(&project.join(OLD_DEST))));
    }
    Ok(notes)
}

const USAGE: &str = "usage: weirdnet-vendor [--check] [--dest DIR] [--from HELPERS] PROJECT

    weirdnet-vendor PROJECT            copy the tool's source to PROJECT/scripts/weirdnet-release
    weirdnet-vendor --check PROJECT    exit 1 if the vendored copy differs from this checkout's

--from defaults to the weirdnet-project-helpers checkout this was built from.";

pub fn main(args: Vec<String>) -> i32 {
    let (mut check_only, mut dest, mut from, mut project) = (false, DEST.to_string(), None, None);
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return 0;
            }
            "--check" => check_only = true,
            "--dest" | "--from" => {
                let Some(v) = it.next() else {
                    eprintln!("{USAGE}\nweirdnet-vendor: {a} needs a value");
                    return 2;
                };
                if a == "--dest" { dest = v } else { from = Some(v) }
            }
            _ if a.starts_with('-') || project.is_some() => {
                eprintln!("{USAGE}\nweirdnet-vendor: unexpected {a}");
                return 2;
            }
            _ => project = Some(a),
        }
    }
    let Some(project) = project else {
        eprintln!("{USAGE}");
        return 2;
    };
    let src = from.map(PathBuf::from).unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    let project = PathBuf::from(project);
    if check_only {
        match check(&src, &project, &dest) {
            Ok(errs) if errs.is_empty() => {
                println!("{}: up to date ({VERSION})", py::display(&project.join(&dest)));
                0
            }
            Ok(errs) => {
                for e in errs {
                    eprintln!("vendor: {e}");
                }
                1
            }
            Err(e) => {
                eprintln!("vendor: {e}");
                1
            }
        }
    } else {
        match vendor(&src, &project, &dest) {
            Ok(notes) => {
                for n in notes {
                    println!("{n}");
                }
                0
            }
            Err(e) => {
                eprintln!("vendor: {e}");
                1
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_then_check() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR"));
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path();
        fs::write(p.join("release.toml"), format!("helpers = \"{VERSION}\"\n")).unwrap();
        assert_eq!(check(src, p, DEST).unwrap(), vec![format!("{}/{DEST} is missing", p.display())]);
        let notes = vendor(src, p, DEST).unwrap();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(check(src, p, DEST).unwrap().is_empty());
        fs::write(p.join(DEST).join("src/extra.rs"), "").unwrap();
        fs::write(p.join(DEST).join("run"), "changed").unwrap();
        fs::create_dir_all(p.join(DEST).join("target/debug")).unwrap();
        fs::write(p.join(DEST).join("target/debug/x"), "").unwrap();
        let errs = check(src, p, DEST).unwrap();
        assert!(errs.iter().any(|e| e.ends_with("/run differs")), "{errs:?}");
        assert!(errs.iter().any(|e| e.ends_with("/src/extra.rs is not part of the tool")), "{errs:?}");
        assert!(!errs.iter().any(|e| e.contains("target")), "{errs:?}");
        vendor(src, p, DEST).unwrap();
        assert!(check(src, p, DEST).unwrap().is_empty());
        fs::write(p.join(OLD_DEST), "").unwrap();
        fs::write(p.join("release.toml"), "helpers = \"0.4.2\"\n").unwrap();
        let errs = check(src, p, DEST).unwrap();
        assert_eq!(errs.len(), 2, "{errs:?}");
    }
}
