//! Creating the GitHub release for an existing tag from the [github] files.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;

use regex::Regex;

use crate::changelog::changelog_notes;
use crate::config::{CONFIG, get_or, strs};
use crate::error::Result;
use crate::platforms::release_ctx;
use crate::proc::{capture, tool};
use crate::version::{fill, is_prerelease, parse_version};
use crate::{bail, err, http, out, py};

/// The name GitHub gives an uploaded file: characters outside letters, digits and ._-+ become '.'.
pub fn github_asset_name(name: &str) -> String {
    static BAD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^A-Za-z0-9._+-]").unwrap());
    BAD.replace_all(name, ".").into_owned()
}

pub fn github_release(version: &str, notes_file: Option<&str>, dry_run: bool, root: &Path, config: Option<&str>) -> Result<i32> {
    let cfg = crate::config::load_config(root, config)?;
    let empty = toml::Table::new();
    let gc = cfg.sub("github").unwrap_or(&empty);
    let version = version.trim_start_matches('v');
    parse_version(version)?;
    let ctx = release_ctx(&cfg, version)?;
    let mut files: Vec<PathBuf> = vec![];
    for pat in strs(gc.get("files")) {
        let full = py::display(&root.join(fill(&pat, &ctx, false)));
        let mut hit = py::glob(&full);
        hit.sort();
        if hit.is_empty() {
            bail!("[github] files: nothing matches {}", fill(&pat, &ctx, false));
        }
        for h in hit {
            let p = PathBuf::from(h);
            if !files.contains(&p) {
                files.push(p);
            }
        }
    }
    if files.is_empty() {
        bail!("{CONFIG} has no [github] files");
    }
    let fname = |f: &PathBuf| f.file_name().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
    let names: Vec<String> = files.iter().map(|f| github_asset_name(&fname(f))).collect();
    let uniq: std::collections::BTreeSet<&String> = names.iter().collect();
    if uniq.len() != names.len() {
        bail!("two files get the same name on GitHub: {}", names.join(", "));
    }
    let work = tempfile::Builder::new().prefix("gh-release-").tempdir().map_err(|e| err!("{e}"))?;
    let mut upload: Vec<PathBuf> = files.clone();
    if let Some(sums) = crate::config::get_s(gc, "sums").filter(|x| !x.is_empty()) {
        let sums = work.path().join(fill(&sums, &ctx, false));
        let mut lines = vec![];
        for (f, n) in files.iter().zip(&names) {
            let data = std::fs::read(f).map_err(|e| err!("{}", py::os_error(&e, f)))?;
            lines.push(format!("{}  {n}", http::sha256_bytes(&data)));
        }
        py::write_text(&sums, &format!("{}\n", lines.join("\n")))?;
        upload.push(sums);
    }
    let notes = match notes_file {
        Some(nf) => py::read_text(Path::new(nf))?,
        None => {
            let cl = cfg.sub("changelog");
            let text = match cl {
                Some(cl) => py::read_text(&root.join(get_or(cl, "path", "CHANGELOG.md")))?,
                None => String::new(),
            };
            let n = changelog_notes(&text, version);
            if n.is_empty() { fill(&get_or(gc, "notes", "{project} {version}"), &ctx, false) } else { n }
        }
    };
    let notes_path = work.path().join("notes.md");
    py::write_text(&notes_path, &format!("{notes}\n"))?;
    let Some(slug) = crate::taur::github_slug(root)? else {
        bail!("origin is not a GitHub repository");
    };
    let gh = tool("WEIRDNET_RELEASE_GH", "gh");
    let tag = ctx["tag"].clone();
    let exists = capture(Command::new(&gh).args(["release", "view", &tag, "-R", &slug, "--json", "tagName"]), None)?.ok();
    let pre = is_prerelease(version)?;
    let mut cmd: Vec<String> = if exists {
        vec![gh.clone(), "release".into(), "upload".into(), tag.clone(), "-R".into(), slug.clone(), "--clobber".into()]
    } else {
        let mut c = vec![
            gh.clone(),
            "release".into(),
            "create".into(),
            tag.clone(),
            "-R".into(),
            slug.clone(),
            "--verify-tag".into(),
            "--title".into(),
            fill(&get_or(gc, "title", "{tag}"), &ctx, false),
            "--notes-file".into(),
            notes_path.to_string_lossy().into_owned(),
        ];
        if pre {
            c.push("--prerelease".into());
        }
        c
    };
    cmd.extend(upload.iter().map(|p| p.to_string_lossy().into_owned()));
    let first = Path::new(&cmd[0]).file_name().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
    let shown: Vec<String> = std::iter::once(first).chain(cmd[1..].iter().cloned()).map(|c| py::shlex_quote(&c)).collect();
    let shown = shown.join(" ");
    if dry_run {
        out!("[dry-run] {shown}");
        for (f, n) in files.iter().zip(&names) {
            let fname = fname(f);
            let note = if *n != fname { format!(" (on GitHub: {n})") } else { String::new() };
            out!("[dry-run]   {fname}{note}");
        }
        return Ok(0);
    }
    out!("{shown}");
    let r = capture(Command::new(&cmd[0]).args(&cmd[1..]), None)?;
    if !r.ok() {
        let m = if r.stderr.is_empty() { &r.stdout } else { &r.stderr };
        bail!("gh release {} failed: {}", if exists { "upload" } else { "create" }, py::head(py::strip(m), 400));
    }
    out!("{} {tag}{}: {} file(s)", if exists { "uploaded to" } else { "created" }, if pre && !exists { " (pre-release)" } else { "" }, upload.len());
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asset_names() {
        assert_eq!(github_asset_name("morph_0.2.0~alpha.8-1_amd64.deb"), "morph_0.2.0.alpha.8-1_amd64.deb");
        assert_eq!(github_asset_name("morph-0.2.0-alpha.8-x86_64.tar.gz"), "morph-0.2.0-alpha.8-x86_64.tar.gz");
    }
}
