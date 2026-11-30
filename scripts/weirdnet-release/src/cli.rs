//! Command line: the same subcommands, options and dispatch as the Python `release.py`.

use std::path::{Path, PathBuf};
use std::process::Command;

use clap::{ArgGroup, Args, Parser, Subcommand};

use crate::changelog::rewrite_changelog;
use crate::config::{CONFIG, VERSION, apply_env, get_or, get_s, load_config, strs, tables, truthy};
use crate::crates::{check_requires_offline, plan_requires, publish_crates, required_crates};
use crate::cut::{CutArgs, cut};
use crate::error::Result;
use crate::files::{plan_files, read_current};
use crate::platforms::{assets, platform_report};
use crate::proc::{capture, tags};
use crate::taur::{TaurArgs, make_srcinfo, parse_pkgbuild, taur, taur_check};
use crate::updates::{UpdatesArgs, updates};
use crate::version::{PRE_STAGES, bump, fill, is_prerelease, parse_version, version_ctx};
use crate::{PROG, bail, err, github, out, py};

const ABOUT: &str = "Cut a release the WeirdBrains way: bump the version files, write the changelog section, run \
the checks, commit, tag (annotated) and push branch and tag in one atomic push, then publish the affected crates.";

#[derive(Parser)]
#[command(name = PROG, version = VERSION, about = ABOUT, infer_long_args = true, disable_version_flag = true)]
struct Cli {
    /// project checkout (default: the current git repository)
    #[arg(long)]
    repo: Option<String>,
    /// config file (default: REPO/release.toml)
    #[arg(long)]
    config: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// bump, changelog, checks, commit, tag, push, crates (the default)
    Cut(Cut),
    /// check release.toml and print the planned bump; change nothing
    Validate,
    /// publish affected public crates for an existing tag
    Crates {
        /// release tag (default: the latest)
        #[arg(long)]
        tag: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// publish the project's TAUR recipe(s) for VERSION
    Taur {
        version: String,
        #[arg(long)]
        package: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, short = 'y')]
        yes: bool,
        #[arg(long)]
        no_verify_sources: bool,
        #[arg(long)]
        taurctl: Option<String>,
    },
    /// write DIR/.SRCINFO from DIR/PKGBUILD
    #[command(name = "taur-srcinfo")]
    TaurSrcinfo {
        #[arg(default_value = ".")]
        dir: String,
        #[arg(long, value_parser = ["auto", "makepkg", "builtin"], default_value = "builtin")]
        tool: String,
    },
    /// is the recipe in DIR ready for VERSION
    #[command(name = "taur-check")]
    TaurCheck { version: String, dir: Option<String> },
    /// check the GitHub release has every [[platforms]] asset
    Assets { version: String },
    /// create the GitHub release for an existing tag from [github] files
    Github {
        version: String,
        /// release notes (default: the version's changelog section)
        #[arg(long)]
        notes_file: Option<String>,
        #[arg(long)]
        dry_run: bool,
    },
    /// build and sign the [updates] self-update bundles for VERSION
    Updates {
        version: String,
        /// where the release archives are (default: REPO/dist)
        #[arg(long)]
        dist: Option<String>,
        /// where the bundles go (default: --dist)
        #[arg(long)]
        out: Option<String>,
        /// the signing program for {signer} (default: [updates] signer)
        #[arg(long)]
        signer: Option<String>,
        /// upload the bundles to the GitHub release
        #[arg(long)]
        upload: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// print the tool version
    Version,
}

#[derive(Args)]
#[command(group(ArgGroup::new("bump").args(["major", "minor", "patch", "version"])))]
struct Cut {
    #[arg(long)]
    major: bool,
    /// the default
    #[arg(long)]
    minor: bool,
    #[arg(long)]
    patch: bool,
    /// explicit X.Y.Z or X.Y.Z-(alpha|beta|rc).N (must increase)
    #[arg(long)]
    version: Option<String>,
    /// release the current version as the first release (no tags yet; the version files keep their version)
    #[arg(long)]
    first: bool,
    /// a pre-release: continue the current one (alpha.7 -> alpha.8) or start one (with
    /// --major/--minor/--patch, default the next minor)
    #[arg(long, value_parser = PRE_STAGES)]
    pre: Option<String>,
    /// changelog bullets / commit body (`Fixed: ...` picks a section)
    message: Vec<String>,
    /// print every step and diff; change nothing
    #[arg(long)]
    dry_run: bool,
    /// don't ask for confirmation
    #[arg(long, short = 'y')]
    yes: bool,
    /// commit and tag, don't push (skips crates)
    #[arg(long)]
    no_push: bool,
    /// skip origin checks (offline)
    #[arg(long)]
    no_fetch: bool,
    /// don't run [checks] commands
    #[arg(long)]
    skip_checks: bool,
    /// don't run [hooks] commands
    #[arg(long)]
    skip_hooks: bool,
    /// don't publish to crates.io
    #[arg(long)]
    skip_crates: bool,
    #[arg(long, value_name = "SHA")]
    expect_head: Option<String>,
    /// release date (default: today in the config timezone)
    #[arg(long)]
    date: Option<String>,
    /// changelog section for plain messages
    #[arg(long, value_parser = crate::version::ORDER)]
    section: Option<String>,
    #[arg(long)]
    allow_empty_changelog: bool,
}

const CMDS: [&str; 12] =
    ["cut", "validate", "assets", "github", "updates", "crates", "taur", "taur-srcinfo", "taur-check", "version", "-h", "--help"];

/// `cut` is the default subcommand: insert it after the global options.
pub fn with_default(mut argv: Vec<String>) -> Vec<String> {
    let mut i = 0;
    while i < argv.len() && (argv[i] == "--repo" || argv[i] == "--config") {
        i += 2;
    }
    if i >= argv.len() || !CMDS.contains(&argv[i].as_str()) {
        argv.insert(i.min(argv.len()), "cut".into());
    }
    argv
}

pub fn find_root(repo: Option<&str>) -> Result<PathBuf> {
    let r = capture(Command::new("git").args(["-C", repo.unwrap_or("."), "rev-parse", "--show-toplevel"]), None)?;
    if r.code != 0 {
        bail!("run this inside the project's git checkout (or pass --repo)");
    }
    Ok(PathBuf::from(py::strip(&r.stdout)))
}

/// Run with the arguments after the program name; the process exit code.
pub fn main(args: Vec<String>) -> i32 {
    let mut argv = vec![PROG.to_string()];
    argv.extend(with_default(args));
    let cli = match Cli::try_parse_from(argv) {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return if e.use_stderr() { 2 } else { 0 };
        }
    };
    match dispatch(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("release: {e}");
            if crate::interrupt::happened() { 130 } else { 1 }
        }
    }
}

fn dispatch(cli: Cli) -> Result<i32> {
    let config = cli.config.as_deref();
    match cli.cmd {
        Cmd::Version => {
            out!("{VERSION}");
            return Ok(0);
        }
        Cmd::TaurSrcinfo { dir, tool } => {
            let d = Path::new(&dir);
            let p = d.join(".SRCINFO");
            py::write_text(&p, &make_srcinfo(d, &tool)?)?;
            out!("wrote {}", py::display(&p));
            return Ok(0);
        }
        _ => {}
    }
    let root = find_root(cli.repo.as_deref())?;
    match cli.cmd {
        Cmd::Version | Cmd::TaurSrcinfo { .. } => unreachable!(),
        Cmd::TaurCheck { version, dir } => {
            let cfg = load_config(&root, config)?;
            let pkgs = cfg.sub("taur").map(|t| tables(t.get("packages"))).unwrap_or_default();
            let empty = toml::Table::new();
            let pkg = pkgs.iter().find(|p| dir.is_none() || get_s(p, "dir").as_deref() == dir.as_deref()).copied().unwrap_or(&empty);
            let rel = match &dir {
                Some(d) if !d.is_empty() => d.clone(),
                _ => get_or(pkg, "dir", "."),
            };
            let d = root.join(&rel);
            let errs = taur_check(version.trim_start_matches('v'), &d, pkg)?;
            for e in &errs {
                eprintln!("taur: {e}");
            }
            if !errs.is_empty() {
                return Ok(1);
            }
            let vals = parse_pkgbuild(&py::read_text(&d.join("PKGBUILD"))?)?;
            let name = match vals.get("pkgname") {
                Some(v) => v.show(),
                None => py::display(&py::norm(&d)).rsplit('/').next().unwrap_or("").to_string(),
            };
            out!("{name} {version}: ready for TAUR");
            Ok(0)
        }
        Cmd::Taur { version, package, dry_run, yes, no_verify_sources, taurctl } => {
            taur(&TaurArgs { version, package, dry_run, yes, no_verify_sources, taurctl }, &root, config)
        }
        Cmd::Updates { version, dist, out, signer, upload, dry_run } => {
            updates(&UpdatesArgs { version, dist, out, signer, upload, dry_run }, &root, config)
        }
        Cmd::Assets { version } => assets(&version, &root, config),
        Cmd::Github { version, notes_file, dry_run } => github::github_release(&version, notes_file.as_deref(), dry_run, &root, config),
        Cmd::Validate => validate(&root, config),
        Cmd::Crates { tag, dry_run, yes } => {
            let cfg = load_config(&root, config)?;
            let pfx = cfg.tag_prefix();
            let have = tags(&root, &pfx)?;
            let tag = match tag.filter(|t| !t.is_empty()) {
                Some(t) => t,
                None => match have.last() {
                    Some(l) => l.1.clone(),
                    None => bail!("no release tag yet"),
                },
            };
            let key = parse_version(tag.get(pfx.len()..).unwrap_or(""))?;
            let older: Vec<&String> = have.iter().filter(|(v, t)| *t != tag && *v < key).map(|x| &x.1).collect();
            publish_crates(&root, &cfg, &apply_env(&cfg), &tag, older.last().map(|s| s.as_str()), dry_run, yes)?;
            Ok(0)
        }
        Cmd::Cut(c) => {
            let part = if c.major {
                Some("major")
            } else if c.minor {
                Some("minor")
            } else if c.patch {
                Some("patch")
            } else {
                None
            };
            let a = CutArgs {
                part: part.map(String::from),
                version: c.version.filter(|v| !v.is_empty()),
                first: c.first,
                pre: c.pre,
                message: c.message,
                dry_run: c.dry_run,
                yes: c.yes,
                no_push: c.no_push,
                no_fetch: c.no_fetch,
                skip_checks: c.skip_checks,
                skip_hooks: c.skip_hooks,
                skip_crates: c.skip_crates,
                expect_head: c.expect_head,
                date: c.date.filter(|d| !d.is_empty()),
                section: c.section,
                allow_empty_changelog: c.allow_empty_changelog,
            };
            cut(&a, &root, config)
        }
    }
}

fn validate(root: &Path, config: Option<&str>) -> Result<i32> {
    let cfg = load_config(root, config)?;
    let old = read_current(root, &cfg)?;
    // From a pre-release, plan the next one of the same stage (what such projects cut).
    let new = if is_prerelease(&old)? { bump(&old, None, Some(PRE_STAGES[parse_version(&old)?.3]))? } else { bump(&old, Some("minor"), None)? };
    let pfx = cfg.tag_prefix();
    let mut ctx = crate::version::ctx(&[
        ("version", &new),
        ("old", &old),
        ("tag", &format!("{pfx}{new}")),
        ("old_tag", &format!("{pfx}{old}")),
        ("date", "2000-01-01"),
        ("title", "validate"),
        ("title_cell", "validate"),
        ("project", &cfg.project()),
        ("tag_prefix", &pfx),
        ("build", ""),
    ]);
    version_ctx(&new, &mut ctx)?;
    let mut plan = plan_files(root, &cfg, &mut ctx)?;
    let reqs = required_crates(root, &cfg, &ctx, false)?;
    check_requires_offline(root, &reqs)?;
    plan_requires(&mut plan, &reqs)?;
    let cl = cfg.sub("changelog");
    if let Some(cl) = cl {
        let p = get_or(cl, "path", "CHANGELOG.md");
        rewrite_changelog(&plan.read(&p)?, cl, &ctx, &["validate".to_string()], "Added", true)?;
    }
    for rel in cfg.sub("crates").map(|c| strs(c.get("publish"))).unwrap_or_default() {
        if !root.join(&rel).join("Cargo.toml").is_file() {
            bail!("[crates] {rel}: no Cargo.toml");
        }
    }
    for pkg in cfg.sub("taur").map(|t| tables(t.get("packages"))).unwrap_or_default() {
        if truthy(pkg.get("command")) || truthy(pkg.get("prepare")) {
            continue;
        }
        let dir = get_s(pkg, "dir").ok_or_else(|| err!("[[taur.packages]] {}: no dir", get_or(pkg, "name", "None")))?;
        if !root.join(fill(&dir, &ctx, false)).join("PKGBUILD").is_file() {
            bail!("[[taur.packages]] {}: no PKGBUILD in {dir}", get_or(pkg, "name", "None"));
        }
    }
    let (lines, problems) = platform_report(&cfg.t);
    if !problems.is_empty() {
        bail!("[[platforms]]: {}", problems.join("; "));
    }
    if !lines.is_empty() {
        out!("platforms:");
        for l in &lines {
            out!("{l}");
        }
    }
    let kind = if is_prerelease(&new)? { "pre-release" } else { "minor" };
    out!(
        "{}: {CONFIG} ok (helpers {VERSION}); next {kind} {old} -> {new} rewrites {} files",
        cfg.project(),
        plan.edits.len() + usize::from(cl.is_some())
    );
    Ok(0)
}
