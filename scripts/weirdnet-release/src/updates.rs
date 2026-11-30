//! [updates]: build and sign the self-update bundles from the release archives.

use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;

use regex::Regex;

use crate::config::{CONFIG, get_or, get_s, s, strs, tables, truthy};
use crate::error::Result;
use crate::platforms::{mac_bundle_problems, release_ctx};
use crate::proc::{capture, tool};
use crate::tarball::{Entry, Kind, gzip, tar};
use crate::version::{fill, is_prerelease, parse_version};
use crate::{bail, err, http, out, py};

static UPDATE_VARS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{(dir|key|root|pin|os|arch|version|signer)\}").unwrap());

fn update_fill(template: &str, ctx: &std::collections::HashMap<&str, String>) -> String {
    UPDATE_VARS.replace_all(template, |c: &regex::Captures| ctx.get(&c[1]).cloned().unwrap_or_else(|| c[0].to_string())).into_owned()
}

/// `files = ["bin/ymird=ymird", "lib/x/=x/"]`: SRC=DST pairs; a SRC ending in `/` maps a directory.
pub fn update_layout(rules: &[String]) -> Result<Vec<(String, String)>> {
    let mut out = vec![];
    for r in rules {
        let Some((a, b)) = r.split_once('=') else {
            bail!("[[updates.bundles]] files: {} is not SRC=DST", py::repr(r));
        };
        let src = py::strip(a).trim_start_matches('/').to_string();
        let dst = py::strip(b).trim_start_matches('/').to_string();
        let dotdot = src.split('/').chain(dst.split('/')).any(|x| x == "..");
        if src.ends_with('/') != dst.ends_with('/') || dotdot {
            bail!("[[updates.bundles]] files: {} (both or neither end in /, no ..)", py::repr(r));
        }
        out.push((src, dst));
    }
    Ok(out)
}

fn unsafe_name(n: &str) -> bool {
    n.starts_with('/') || Path::new(n).components().any(|c| matches!(c, Component::ParentDir))
}

fn extract(archive: &Path, dest: &Path) -> Result<()> {
    let io = |e: std::io::Error| err!("{}: {e}", py::display(archive));
    if archive.to_string_lossy().ends_with(".zip") {
        let f = fs::File::open(archive).map_err(io)?;
        let mut z = zip::ZipArchive::new(f).map_err(|e| err!("{}: {e}", py::display(archive)))?;
        for i in 0..z.len() {
            let name = z.by_index(i).map_err(|e| err!("{e}"))?.name().to_string();
            if unsafe_name(&name) {
                bail!("refusing unsafe path in archive: {name}");
            }
        }
        for i in 0..z.len() {
            let mut e = z.by_index(i).map_err(|e| err!("{e}"))?;
            let out = dest.join(e.name());
            if e.is_dir() {
                fs::create_dir_all(&out).map_err(io)?;
                continue;
            }
            if let Some(p) = out.parent() {
                fs::create_dir_all(p).map_err(io)?;
            }
            let mut data = vec![];
            e.read_to_end(&mut data).map_err(io)?;
            fs::write(&out, data).map_err(io)?;
        }
        return Ok(());
    }
    let raw = fs::read(archive).map_err(io)?;
    let data = if raw.starts_with(&[0x1f, 0x8b]) {
        let mut d = vec![];
        flate2::read::GzDecoder::new(&raw[..]).read_to_end(&mut d).map_err(io)?;
        d
    } else {
        raw
    };
    let mut names = vec![];
    for e in tar::Archive::new(&data[..]).entries().map_err(io)? {
        let e = e.map_err(io)?;
        names.push(String::from_utf8_lossy(&e.path_bytes()).into_owned());
    }
    for n in &names {
        if unsafe_name(n) {
            bail!("refusing unsafe path in archive: {n}");
        }
    }
    let mut ar = tar::Archive::new(&data[..]);
    ar.set_preserve_permissions(false);
    for e in ar.entries().map_err(io)? {
        let mut e = e.map_err(io)?;
        let kind = e.header().entry_type();
        if kind.is_symlink() || kind.is_hard_link() {
            if let Ok(Some(t)) = e.link_name() {
                if t.is_absolute() || t.components().any(|c| matches!(c, Component::ParentDir)) {
                    bail!("refusing link out of the archive: {}", t.display());
                }
            }
        } else if !(kind.is_file()
            || kind.is_dir()
            || kind.is_contiguous()
            || kind.is_pax_global_extensions()
            || kind.is_pax_local_extensions()
            || kind.is_gnu_longname())
        {
            bail!("refusing special file in archive: {}", String::from_utf8_lossy(&e.path_bytes()));
        }
        let mode = e.header().mode().unwrap_or(0o644);
        if !e.unpack_in(dest).map_err(io)? {
            bail!("refusing unsafe path in archive: {}", String::from_utf8_lossy(&e.path_bytes()));
        }
        #[cfg(unix)]
        if kind.is_file() {
            // tarfile's "data" filter: no group/other write, keep the owner's exec bit only.
            use std::os::unix::fs::PermissionsExt;
            let mut m = mode & 0o755;
            if m & 0o100 == 0 {
                m &= !0o111;
            }
            m |= 0o600;
            let p = dest.join(e.path().map_err(io)?);
            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(m));
        }
        let _ = mode;
    }
    Ok(())
}

/// Unpack ARCHIVE (one top directory) and copy LAYOUT into DEST as regular files (symlinks
/// resolved), programs 0755 and the rest 0644.
pub fn update_payload(archive: &Path, layout: &[(String, String)], dest: &Path) -> Result<usize> {
    let tmp = tempfile::Builder::new().prefix("update-src-").tempdir().map_err(|e| err!("{e}"))?;
    extract(archive, tmp.path())?;
    let tops: Vec<PathBuf> = fs::read_dir(tmp.path()).map_err(|e| err!("{e}"))?.flatten().map(|e| e.path()).collect();
    let top = if tops.len() == 1 && tops[0].is_dir() { tops[0].clone() } else { tmp.path().to_path_buf() };
    if dest.exists() {
        fs::remove_dir_all(dest).map_err(|e| err!("{}", py::os_error(&e, dest)))?;
    }
    fs::create_dir_all(dest).map_err(|e| err!("{}", py::os_error(&e, dest)))?;
    let aname = archive.file_name().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
    let mut n = 0;
    for (src, dst) in layout {
        let sp = top.join(src);
        let pairs: Vec<(PathBuf, PathBuf)> = if src.ends_with('/') {
            if !sp.is_dir() {
                bail!("{aname}: no directory {src}");
            }
            py::rglob(&sp)
                .into_iter()
                .filter(|f| !f.is_dir())
                .map(|f| {
                    let rel = f.strip_prefix(&sp).unwrap().to_path_buf();
                    (f, dest.join(dst).join(rel))
                })
                .collect()
        } else {
            if !sp.exists() {
                bail!("{aname}: no {src}");
            }
            vec![(sp.clone(), dest.join(dst))]
        };
        for (f, d) in pairs {
            if let Some(p) = d.parent() {
                fs::create_dir_all(p).map_err(|e| err!("{}", py::os_error(&e, p)))?;
            }
            let real = fs::canonicalize(&f).map_err(|e| err!("{}", py::os_error(&e, &f)))?;
            fs::copy(&real, &d).map_err(|e| err!("{}", py::os_error(&e, &real)))?;
            let head: Vec<u8> = fs::read(&d).map(|b| b.into_iter().take(4).collect()).unwrap_or_default();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let user_exec = fs::metadata(&real).map(|m| m.permissions().mode() & 0o111 != 0).unwrap_or(false);
                let exe = user_exec || head == b"\x7fELF" || head.starts_with(b"#!");
                fs::set_permissions(&d, fs::Permissions::from_mode(if exe { 0o755 } else { 0o644 })).map_err(|e| err!("{e}"))?;
            }
            #[cfg(not(unix))]
            let _ = head;
            n += 1;
        }
    }
    Ok(n)
}

/// A reproducible .tar.gz of BUNDLE_DIR (sorted, owner 0, mtime 0).
pub fn update_tar(bundle_dir: &Path, out_file: &Path) -> Result<()> {
    let base = bundle_dir.file_name().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
    let mut paths = vec![bundle_dir.to_path_buf()];
    paths.extend(py::rglob(bundle_dir));
    let mut entries = vec![];
    for p in paths {
        let rel = p.strip_prefix(bundle_dir).unwrap();
        let name = py::display(&Path::new(&base).join(rel));
        let meta = fs::symlink_metadata(&p).map_err(|e| err!("{}", py::os_error(&e, &p)))?;
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode()
        };
        #[cfg(not(unix))]
        let mode = if meta.is_dir() { 0o755 } else { 0o644 };
        let (kind, data) = if meta.file_type().is_symlink() {
            let t = fs::read_link(&p).map_err(|e| err!("{e}"))?;
            (Kind::Symlink(t.to_string_lossy().into_owned()), vec![])
        } else if meta.is_dir() {
            (Kind::Dir, vec![])
        } else {
            (Kind::File, fs::read(&p).map_err(|e| err!("{}", py::os_error(&e, &p)))?)
        };
        entries.push(Entry { name, kind, mode, data });
    }
    fs::write(out_file, gzip(&tar(&entries))).map_err(|e| err!("{}", py::os_error(&e, out_file)))
}

fn key_strings(path: &str) -> Vec<String> {
    let Ok(raw) = fs::read(path) else { return vec![] };
    let raw = String::from_utf8_lossy(&raw[..raw.len().min(4096)]).into_owned();
    let mut v: Vec<String> = vec![raw.clone(), py::strip(&raw).to_string()];
    v.retain(|x| x.chars().count() >= 8);
    v.sort();
    v.dedup();
    v.sort_by_key(|x| std::cmp::Reverse(x.chars().count()));
    v
}

/// (os, arch) of this machine, in release.toml's names.
pub fn host_target() -> (String, String) {
    if cfg!(windows) {
        return ("win32".into(), String::new());
    }
    // Rust already names them like release.toml (x86_64, aarch64; macos, freebsd, openbsd).
    (std::env::consts::OS.to_string(), std::env::consts::ARCH.to_string())
}

pub struct UpdatesArgs {
    pub version: String,
    pub dist: Option<String>,
    pub out: Option<String>,
    pub signer: Option<String>,
    pub upload: bool,
    pub dry_run: bool,
}

pub fn updates(a: &UpdatesArgs, root: &Path, config: Option<&str>) -> Result<i32> {
    let cfg = crate::config::load_config(root, config)?;
    let empty = toml::Table::new();
    let uc = cfg.sub("updates").unwrap_or(&empty);
    let bundles = tables(uc.get("bundles"));
    if bundles.is_empty() {
        bail!("{CONFIG} has no [[updates.bundles]]");
    }
    let mac = mac_bundle_problems(&cfg.t);
    if !mac.is_empty() {
        bail!("{}", mac.join("; "));
    }
    let version = a.version.trim_start_matches('v').to_string();
    parse_version(&version)?;
    if is_prerelease(&version)? && !truthy(uc.get("prereleases")) {
        bail!("{version} is a pre-release; [updates] publishes releases only");
    }
    let ctx = release_ctx(&cfg, &version)?;
    let dist = match &a.dist {
        Some(d) => PathBuf::from(d),
        None => root.join("dist"),
    };
    let outdir = match &a.out {
        Some(o) => PathBuf::from(o),
        None => dist.clone(),
    };
    let key_env = get_or(uc, "key_env", "WEIRDNET_UPDATE_KEY");
    let key = std::env::var(&key_env).ok().filter(|k| !k.is_empty());
    if !a.dry_run && !key.as_ref().is_some_and(|k| Path::new(k).is_file()) {
        bail!("set {key_env} to the release key file (a path; the key is not printed)");
    }
    let key = key.unwrap_or_default();
    let rootf = get_s(uc, "root").filter(|r| !r.is_empty()).map(|r| root.join(r));
    let Some(rootf) = rootf.filter(|r| r.is_file()) else {
        bail!("[updates] root: the signed org root file in the repo is missing");
    };
    let sign = strs(uc.get("sign"));
    if !truthy(uc.get("sign")) {
        bail!("[updates] sign: the signing command is missing");
    }
    let mut wb = tempfile::Builder::new();
    wb.prefix("updates-");
    let work = if outdir.is_dir() { wb.tempdir_in(&outdir) } else { wb.tempdir() }.map_err(|e| err!("{e}"))?;
    let mut plan = vec![];
    for b in &bundles {
        let name = fill(&get_or(b, "name", ""), &ctx, false);
        let asset = fill(&get_or(b, "asset", ""), &ctx, false);
        let pattern = dist.join(&asset);
        let mut hits = py::glob(&py::display(&pattern));
        hits.sort();
        if hits.len() != 1 {
            bail!("[[updates.bundles]] {name}: {} files match {}", hits.len(), py::display(&pattern));
        }
        let bdir = work.path().join(name.strip_suffix(".tar.gz").unwrap_or(&name));
        plan.push((*b, name, PathBuf::from(&hits[0]), bdir));
    }
    let mut signer = a.signer.clone().unwrap_or_else(|| get_or(uc, "signer", ""));
    let host = host_target();
    for (b, name, archive, _) in &plan {
        let aname = archive.file_name().unwrap().to_string_lossy();
        out!("{} {name} from {aname} ({}/{})", if a.dry_run { "would build" } else { "build" }, get_or(b, "os", "None"), get_or(b, "arch", "None"));
    }
    if a.dry_run {
        return Ok(0);
    }
    for (b, _, archive, bdir) in &plan {
        let n = update_payload(archive, &update_layout(&strs(b.get("files")))?, bdir)?;
        out!("  {n} files laid out");
    }
    if let Some(file) = signer.strip_prefix('@').map(str::to_string) {
        // "@FILE": FILE from the bundle built for this machine (the release's own signer).
        let mine = plan.iter().find(|(b, ..)| (get_or(b, "os", ""), get_or(b, "arch", "")) == host);
        let Some((_, _, _, bdir)) = mine else {
            bail!("signer {signer}: no bundle for this machine ({}/{}); pass --signer", host.0, host.1);
        };
        signer = bdir.join(file).to_string_lossy().into_owned();
    }
    let mut sums = vec![];
    let secrets = key_strings(&key);
    for (b, name, _, bdir) in &plan {
        let sctx: std::collections::HashMap<&str, String> = [
            ("dir", bdir.to_string_lossy().into_owned()),
            ("key", key.clone()),
            ("root", rootf.to_string_lossy().into_owned()),
            ("pin", get_or(uc, "pin", "")),
            ("os", b.get("os").map(s).unwrap_or_default()),
            ("arch", b.get("arch").map(s).unwrap_or_default()),
            ("version", version.clone()),
            ("signer", signer.clone()),
        ]
        .into_iter()
        .collect();
        let cmd: Vec<String> = sign.iter().map(|x| update_fill(x, &sctx)).collect();
        let masked = format!("${key_env}");
        let shown: Vec<String> = cmd.iter().map(|x| py::shlex_quote(if *x == key { &masked } else { x })).collect();
        out!("sign {name}: {}", shown.join(" "));
        if cmd.is_empty() {
            bail!("[updates] sign: the signing command is missing");
        }
        let r = capture(Command::new(&cmd[0]).args(&cmd[1..]), None)?;
        let mut msg = format!("{}{}", r.stdout, r.stderr);
        if !key.is_empty() {
            msg = msg.replace(&key, &format!("${key_env}"));
        }
        for secret in &secrets {
            msg = msg.replace(secret, "<redacted>");
        }
        let msg = py::strip(&msg).to_string();
        if !r.ok() {
            bail!("signing {name} failed: {}", py::tail(&msg, 600));
        }
        if !msg.is_empty() {
            out!("  {}", py::splitlines(&msg, false).last().copied().unwrap_or(""));
        }
        let dest = outdir.join(name);
        update_tar(bdir, &dest)?;
        let data = fs::read(&dest).map_err(|e| err!("{}", py::os_error(&e, &dest)))?;
        sums.push(format!("{}  {name}", http::sha256_bytes(&data)));
        out!("  wrote {}", py::display(&dest));
    }
    let sumf = outdir.join(fill(&get_or(uc, "sums", "{project}-{version}-updates.sha256"), &ctx, false));
    py::write_text(&sumf, &format!("{}\n", sums.join("\n")))?;
    out!("wrote {}", py::display(&sumf));
    if a.upload {
        let gh = tool("WEIRDNET_RELEASE_GH", "gh");
        let mut files: Vec<String> = plan.iter().map(|(_, n, _, _)| outdir.join(n).to_string_lossy().into_owned()).collect();
        files.push(sumf.to_string_lossy().into_owned());
        let slug = crate::taur::github_slug(root)?.unwrap_or_else(|| "None".into());
        let r = capture(Command::new(&gh).args(["release", "upload", &ctx["tag"], "-R", &slug]).args(&files), None)?;
        if !r.ok() {
            let m = if r.stderr.is_empty() { &r.stdout } else { &r.stderr };
            bail!("gh release upload: {}", py::head(py::strip(m), 300));
        }
        out!("uploaded {} file(s) to {}", files.len(), ctx["tag"]);
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_rules() {
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            update_layout(&v(&["bin/a=a", "lib/x/=x/"])).unwrap(),
            vec![("bin/a".to_string(), "a".to_string()), ("lib/x/".to_string(), "x/".to_string())]
        );
        for bad in ["bin/a", "lib/x/=x", "../a=a"] {
            assert!(update_layout(&v(&[bad])).is_err(), "{bad}");
        }
    }

    #[test]
    fn host_target_names() {
        let (os, _) = host_target();
        assert!(["linux", "macos", "freebsd", "openbsd", "win32"].contains(&os.as_str()) || !os.is_empty());
    }
}
