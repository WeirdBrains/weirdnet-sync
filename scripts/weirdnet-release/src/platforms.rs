//! The [[platforms]] matrix and the GitHub release assets it promises.

use std::path::Path;
use std::process::Command;
use std::sync::LazyLock;

use regex::Regex;
use toml::{Table, Value};

use crate::config::{CONFIG, Config, items, s, s_opt, strs, tables, truthy};
use crate::error::Result;
use crate::proc::{capture, tool};
use crate::version::{Ctx, ctx as mkctx, fill, is_prerelease, parse_version, version_ctx};
use crate::{bail, out, py};

pub const OSES: [&str; 7] = ["linux", "macos", "windows", "android", "ios", "freebsd", "openbsd"];
pub const ARCHES: [&str; 3] = ["x86_64", "aarch64", "universal"];
/// macOS is Apple Silicon only (since 0.4.2).
pub const MAC_ARCHES: [&str; 1] = ["aarch64"];
static MAC_INTEL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)x86_64|x86-64|amd64|\bx64\b|\bintel\b|universal").unwrap());

pub fn formats(os: &str) -> &'static [&'static str] {
    match os {
        "linux" => &["tar.gz", "zip", "pkg.tar.zst", "deb", "rpm", "nix", "appimage", "flatpak"],
        "macos" => &["tar.gz", "zip", "dmg", "app", "pkg", "brew-formula", "brew-cask"],
        "windows" => &["zip", "exe", "exe-wix", "msi", "winget"],
        "android" => &["apk", "aab"],
        "ios" => &["ipa"],
        "freebsd" => &["tar.gz", "pkg"],
        "openbsd" => &["tar.gz", "tgz"],
        _ => &[],
    }
}

pub fn channels(os: &str) -> &'static [&'static str] {
    match os {
        "linux" => &["github", "taur", "nix", "flathub", "apt-repo", "rpm-repo"],
        "macos" => &["github", "homebrew", "mac-app-store"],
        "windows" => &["github", "winget", "microsoft-store"],
        "android" => &["github", "google-play", "fdroid", "apk-sideload"],
        "ios" => &["app-store", "testflight", "eu-marketplace", "altstore", "adhoc-ipa"],
        "freebsd" | "openbsd" => &["github"],
        _ => &[],
    }
}

/// (lines, problems) for the [[platforms]] matrix: every OS is either listed or opted out.
pub fn platform_report(cfg: &Table) -> (Vec<String>, Vec<String>) {
    let plats = tables(cfg.get("platforms"));
    let (mut lines, mut problems, mut seen) = (vec![], vec![], vec![]);
    for p in &plats {
        let os = p.get("os").and_then(Value::as_str).filter(|o| OSES.contains(o));
        let Some(os) = os else {
            problems.push(format!(
                "[[platforms]] os {} is not one of {}",
                p.get("os").map(crate::config::repr).unwrap_or_else(|| "None".into()),
                py::repr_list(&OSES)
            ));
            continue;
        };
        seen.push(os);
        if truthy(p.get("opt_out")) {
            lines.push(format!("  {os}: opted out ({})", s_opt(p.get("opt_out"))));
            continue;
        }
        let arch: Vec<String> = match p.get("arch") {
            Some(v) => items(Some(v)).iter().map(s).collect(),
            None if os == "macos" => MAC_ARCHES.iter().map(|x| x.to_string()).collect(),
            None => vec!["x86_64".into(), "aarch64".into()],
        };
        let bad: Vec<&String> = arch.iter().filter(|a| !ARCHES.contains(&a.as_str())).collect();
        if os == "macos" {
            let intel: Vec<&String> = arch.iter().filter(|a| ARCHES.contains(&a.as_str()) && !MAC_ARCHES.contains(&a.as_str())).collect();
            if !intel.is_empty() {
                problems.push(format!(
                    "macos: arch {} is not supported (Apple Silicon only: use {})",
                    py::repr_list(&intel),
                    py::repr_list(&MAC_ARCHES)
                ));
            }
            let intel_assets: Vec<String> = strs(p.get("assets")).into_iter().filter(|x| MAC_INTEL.is_match(x)).collect();
            if !intel_assets.is_empty() {
                problems.push(format!("macos: assets {} name an Intel or universal build (Apple Silicon only)", py::repr_list(&intel_assets)));
            }
        }
        let fmts = strs(p.get("formats"));
        let badf: Vec<&String> = fmts.iter().filter(|f| !formats(os).contains(&f.as_str())).collect();
        if !bad.is_empty() {
            problems.push(format!("{os}: unknown arch {} (use {})", py::repr_list(&bad), py::repr_list(&ARCHES)));
        }
        if !badf.is_empty() {
            problems.push(format!("{os}: unknown formats {} (use {})", py::repr_list(&badf), py::repr_list(formats(os))));
        }
        if !truthy(p.get("formats")) {
            problems.push(format!("{os}: no formats"));
        }
        let chans = strs(p.get("channels"));
        let badc: Vec<&String> = chans.iter().filter(|c| !channels(os).contains(&c.as_str())).collect();
        if !badc.is_empty() {
            problems.push(format!("{os}: unknown channels {} (use {})", py::repr_list(&badc), py::repr_list(channels(os))));
        }
        let need: &[&str] = if ["android", "ios", "macos"].contains(&os) { &["aarch64"] } else { &["x86_64", "aarch64"] };
        let missing: Vec<&str> = need.iter().copied().filter(|a| !arch.iter().any(|x| x == a) && !arch.iter().any(|x| x == "universal")).collect();
        let note = if missing.is_empty() {
            String::new()
        } else {
            let an = if truthy(p.get("arch_note")) { format!(" ({})", s_opt(p.get("arch_note"))) } else { String::new() };
            format!("; no {}{an}", missing.join(", "))
        };
        let ch = if chans.is_empty() { "; no channels".to_string() } else { format!("; channels {}", chans.join(", ")) };
        let assets = if truthy(p.get("assets")) { "" } else { "; no release assets yet" };
        lines.push(format!("  {os} [{}]: {}{note}{ch}{assets}", arch.join(", "), fmts.join(", ")));
    }
    for os in OSES {
        if !plats.is_empty() && !seen.contains(&os) {
            lines.push(format!("  {os}: not listed (add it, or opt out with a reason)"));
        }
    }
    problems.extend(mac_bundle_problems(cfg));
    (lines, problems)
}

/// [[updates.bundles]] for macOS must not be Intel (x86_64) or universal builds.
pub fn mac_bundle_problems(cfg: &Table) -> Vec<String> {
    let bundles = crate::config::sub(cfg, "updates").map(|u| tables(u.get("bundles"))).unwrap_or_default();
    bundles
        .into_iter()
        .filter(|b| b.get("os").and_then(Value::as_str) == Some("macos"))
        .filter(|b| MAC_INTEL.is_match(&b.get("arch").map(s).unwrap_or_default()))
        .map(|b| {
            format!(
                "[[updates.bundles]] {}: macos arch {} is not supported (Apple Silicon only: use 'aarch64')",
                s_opt(b.get("name")),
                b.get("arch").map(crate::config::repr).unwrap_or_else(|| "None".into())
            )
        })
        .collect()
}

pub fn release_ctx(cfg: &Config, version: &str) -> Result<Ctx> {
    let mut ctx = mkctx(&[("version", version), ("tag", &format!("{}{version}", cfg.tag_prefix())), ("project", &cfg.project())]);
    version_ctx(version, &mut ctx)?;
    Ok(ctx)
}

/// Check the GitHub release for VERSION has every [[platforms]] asset.
pub fn assets(version: &str, root: &Path, config: Option<&str>) -> Result<i32> {
    let cfg = crate::config::load_config(root, config)?;
    let plats: Vec<&Table> = tables(cfg.get("platforms")).into_iter().filter(|p| !truthy(p.get("opt_out"))).collect();
    if plats.is_empty() {
        bail!("{CONFIG} has no [[platforms]] with assets");
    }
    let version = version.trim_start_matches('v');
    parse_version(version)?;
    let ctx = release_ctx(&cfg, version)?;
    let slug = crate::taur::github_slug(root)?.unwrap_or_else(|| "None".into());
    let gh = tool("WEIRDNET_RELEASE_GH", "gh");
    let tag = &ctx["tag"];
    let r = capture(Command::new(&gh).args(["release", "view", tag, "-R", &slug, "--json", "assets,isDraft,isPrerelease"]), None)?;
    if !r.ok() {
        let m = if r.stderr.is_empty() { &r.stdout } else { &r.stderr };
        bail!("gh release view {tag}: {}", py::head(py::strip(m), 300));
    }
    let rel: serde_json::Value = serde_json::from_str(&r.stdout).map_err(|e| crate::err!("gh release view {tag}: {e}"))?;
    let have: Vec<String> = rel
        .get("assets")
        .and_then(|a| a.as_array())
        .map(|a| a.iter().filter_map(|x| x.get("name").and_then(|n| n.as_str()).map(str::to_string)).collect())
        .unwrap_or_default();
    let mut bad = 0;
    for p in &plats {
        for pat in strs(p.get("assets")) {
            let want = fill(&pat, &ctx, false);
            let hit: Vec<&String> = have.iter().filter(|n| py::fnmatch(n, &want)).collect();
            let extra = if !hit.is_empty() && !(hit.len() == 1 && *hit[0] == want) {
                format!(" ({})", hit.iter().map(|x| x.as_str()).collect::<Vec<_>>().join(", "))
            } else {
                String::new()
            };
            out!("{} {}: {want}{extra}", if hit.is_empty() { "MISSING" } else { "ok " }, s_opt(p.get("os")));
            if hit.is_empty() {
                bad += 1;
            }
        }
    }
    if rel.get("isDraft").is_some_and(json_truthy) {
        out!("note: {tag} is still a draft");
    }
    if let Some(pre) = rel.get("isPrerelease") {
        if json_truthy(pre) != is_prerelease(version)? {
            out!("WRONG {tag} is {}marked pre-release", if json_truthy(pre) { "" } else { "not " });
            bad += 1;
        }
    }
    if bad > 0 {
        bail!("{bad} expected asset(s) missing from {tag}");
    }
    Ok(0)
}

fn json_truthy(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Null => false,
        serde_json::Value::Bool(b) => *b,
        serde_json::Value::Number(n) => n.as_f64() != Some(0.0),
        serde_json::Value::String(s) => !s.is_empty(),
        serde_json::Value::Array(a) => !a.is_empty(),
        serde_json::Value::Object(o) => !o.is_empty(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(s: &str) -> Table {
        s.parse().unwrap()
    }

    #[test]
    fn report() {
        let c = cfg(r#"
[[platforms]]
os = "linux"
formats = ["tar.gz", "pkg.tar.zst"]
channels = ["github", "taur"]
[[platforms]]
os = "android"
arch = ["aarch64"]
formats = ["apk", "aab"]
channels = ["fdroid", "apk-sideload"]
[[platforms]]
os = "ios"
opt_out = "no iOS app yet"
"#);
        let (lines, problems) = platform_report(&c);
        assert!(problems.is_empty());
        let text = lines.join("\n");
        assert!(text.contains("macos: not listed"));
        assert!(text.contains("ios: opted out"));
        assert!(text.contains("channels fdroid, apk-sideload"));
        let (_, problems) = platform_report(&cfg("[[platforms]]\nos = \"ios\"\nformats = [\"apk\"]\nchannels = [\"fdroid\"]\n"));
        assert_eq!(problems.len(), 2);
    }

    #[test]
    fn bsd_problems() {
        let probs = |s: &str| platform_report(&cfg(&format!("[[platforms]]\n{s}"))).1;
        assert_eq!(
            probs("os = \"freebsd\"\nformats = [\"tgz\", \"deb\"]\nchannels = [\"github\"]"),
            vec!["freebsd: unknown formats ['tgz', 'deb'] (use ['tar.gz', 'pkg'])"]
        );
        assert_eq!(
            probs("os = \"freebsd\"\nformats = [\"tar.gz\"]\nchannels = [\"taur\", \"homebrew\"]"),
            vec!["freebsd: unknown channels ['taur', 'homebrew'] (use ['github'])"]
        );
        assert_eq!(
            probs("os = \"openbsd\"\nformats = [\"tar.gz\"]\nchannels = [\"github\"]\narch = [\"riscv64\"]"),
            vec!["openbsd: unknown arch ['riscv64'] (use ['x86_64', 'aarch64', 'universal'])"]
        );
        assert_eq!(probs("os = \"freebsd\"\nchannels = [\"github\"]"), vec!["freebsd: no formats"]);
        assert!(probs("os = \"netbsd\"\nformats = [\"tar.gz\"]")[0].contains("is not one of"));
        let (lines, problems) =
            platform_report(&cfg("[[platforms]]\nos = \"freebsd\"\narch = [\"x86_64\"]\nformats = [\"pkg\"]\nchannels = [\"github\"]\n"));
        assert!(problems.is_empty());
        assert!(lines.iter().any(|l| l.starts_with("  freebsd [x86_64]: pkg; no aarch64")));
    }

    #[test]
    fn macos_is_apple_silicon_only() {
        let mac = "os = \"macos\"\nformats = [\"tar.gz\", \"dmg\"]\nchannels = [\"github\", \"homebrew\"]\n";
        let (lines, problems) = platform_report(&cfg(&format!("[[platforms]]\n{mac}assets = [\"demo-{{version}}.dmg\"]\n")));
        assert!(problems.is_empty());
        assert!(lines.contains(&"  macos [aarch64]: tar.gz, dmg; channels github, homebrew".to_string()));
        for arch in ["[\"x86_64\", \"aarch64\"]", "[\"x86_64\"]", "[\"universal\"]"] {
            let (_, p) = platform_report(&cfg(&format!("[[platforms]]\n{mac}assets = [\"x.dmg\"]\narch = {arch}\n")));
            assert_eq!(p.len(), 1, "{p:?}");
            assert!(p[0].contains("is not supported (Apple Silicon only: use ['aarch64'])"));
        }
        let (_, p) = platform_report(&cfg(&format!(
            "[[platforms]]\n{mac}assets = [\"demo-{{version}}-x86_64-apple-darwin.tar.gz\", \"demo-{{version}}-macos-universal.dmg\", \"demo.dmg\"]\n"
        )));
        assert_eq!(
            p,
            vec![
                "macos: assets ['demo-{version}-x86_64-apple-darwin.tar.gz', 'demo-{version}-macos-universal.dmg'] name an Intel or universal build (Apple Silicon only)"
            ]
        );
        let c = cfg(r#"
[[updates.bundles]]
name = "a"
os = "macos"
arch = "aarch64"
[[updates.bundles]]
name = "b"
os = "macos"
arch = "x86_64"
[[updates.bundles]]
name = "c"
os = "macos"
arch = "universal"
[[updates.bundles]]
name = "d"
os = "linux"
arch = "x86_64"
"#);
        assert_eq!(
            mac_bundle_problems(&c),
            vec![
                "[[updates.bundles]] b: macos arch 'x86_64' is not supported (Apple Silicon only: use 'aarch64')",
                "[[updates.bundles]] c: macos arch 'universal' is not supported (Apple Silicon only: use 'aarch64')"
            ]
        );
        assert_eq!(platform_report(&c).1, mac_bundle_problems(&c));
    }
}
