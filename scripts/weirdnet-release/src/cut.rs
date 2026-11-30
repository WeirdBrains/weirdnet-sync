//! `cut`: preflight, bump, changelog, hooks and checks, commit, annotated tag, one atomic push,
//! crates.io, next steps.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::sync::LazyLock;

use regex::Regex;

use crate::changelog::{changelog_section, rewrite_changelog};
use crate::config::{Config, apply_env, get_or, load_config, strs, truthy};
use crate::crates::{
    check_requires_offline, lock_update_cmd, plan_requires, publish_crates, publish_crates_preview, required_crates, verify_required_lock,
};
use crate::difflib::unified_diff;
use crate::error::{ReleaseError, Result};
use crate::files::{Plan, plan_files, read_current};
use crate::proc::{confirm, git, git_out, git_try, hook_env, run_cmds, status, tags, tracked};
use crate::version::{Ctx, ORDER, bump, fill, parse_version, today, version_ctx};
use crate::{bail, err, interrupt, out, py};

#[derive(Default)]
pub struct CutArgs {
    pub part: Option<String>,
    pub version: Option<String>,
    pub first: bool,
    pub pre: Option<String>,
    pub message: Vec<String>,
    pub dry_run: bool,
    pub yes: bool,
    pub no_push: bool,
    pub no_fetch: bool,
    pub skip_checks: bool,
    pub skip_hooks: bool,
    pub skip_crates: bool,
    pub expect_head: Option<String>,
    pub date: Option<String>,
    pub section: Option<String>,
    pub allow_empty_changelog: bool,
}

pub fn preflight(root: &Path, cfg: &Config, tag: &str, new: &str, expect_head: Option<&str>, fetch: bool) -> Result<String> {
    let branch = cfg.str("branch");
    let remote = cfg.str("remote");
    let cur = py::strip(&git_try(root, &["symbolic-ref", "--quiet", "--short", "HEAD"])?.stdout).to_string();
    if cur != branch {
        let on = if cur.is_empty() { "a detached HEAD" } else { &cur };
        bail!("not on {branch} (on {on}); releases are cut from {branch}");
    }
    let mut args = vec!["status", "--porcelain"];
    if truthy(cfg.get("ignore_untracked")) {
        args.push("--untracked-files=no");
    }
    let dirty = git(root, &args)?.stdout;
    let dirty = py::strip(&dirty);
    if !dirty.is_empty() {
        bail!("the working tree is not clean (commit or stash first):\n{dirty}");
    }
    if !git_try(root, &["diff", "--cached", "--quiet"])?.ok() {
        bail!("staged changes are present");
    }
    let head = py::strip(&git(root, &["rev-parse", "HEAD"])?.stdout).to_string();
    if let Some(e) = expect_head.filter(|e| !e.is_empty()) {
        if !head.starts_with(&e.to_lowercase()) {
            bail!("HEAD is {}, not --expect-head {e}", py::head(&head, 12));
        }
    }
    if fetch {
        git(root, &["fetch", "--quiet", &remote, &branch])?;
        let r = git(root, &["ls-remote", "--tags", &remote, &format!("refs/tags/{tag}")])?;
        if !py::strip(&r.stdout).is_empty() {
            bail!("tag {tag} already exists on {remote}");
        }
    }
    let rm = py::strip(&git_try(root, &["rev-parse", "--verify", "--quiet", &format!("refs/remotes/{remote}/{branch}")])?.stdout).to_string();
    if !rm.is_empty() && !git_try(root, &["merge-base", "--is-ancestor", &rm, &head])?.ok() {
        bail!("{branch} is behind or has diverged from {remote}/{branch}; pull (rebase) first");
    }
    if git_try(root, &["rev-parse", "--verify", "--quiet", &format!("refs/tags/{tag}")])?.ok() {
        bail!("tag {tag} already exists");
    }
    let have = tags(root, &cfg.tag_prefix())?;
    if let Some(last) = have.last() {
        if parse_version(new)? <= last.0 {
            bail!("{new} is not newer than the latest tag {}", last.1);
        }
    }
    Ok(head)
}

pub fn show_diff(rel: &str, o: Option<&str>, n: Option<&str>, limit: usize) {
    let from = if o.is_some() { format!("a/{rel}") } else { "/dev/null".into() };
    let to = if n.is_some() { format!("b/{rel}") } else { "/dev/null".into() };
    let a = py::splitlines(o.unwrap_or(""), true);
    let b = py::splitlines(n.unwrap_or(""), true);
    let lines = unified_diff(&a, &b, &from, &to, 1);
    let mut stdout = std::io::stdout().lock();
    for l in lines.iter().take(limit) {
        let _ = stdout.write_all(l.as_bytes());
    }
    drop(stdout);
    if lines.len() > limit {
        out!("... ({} more diff lines)", lines.len() - limit);
    }
    if !lines.is_empty() && !lines[lines.len().min(limit) - 1].ends_with('\n') {
        out!();
    }
}

fn str_args(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

pub fn cut(a: &CutArgs, root: &Path, config: Option<&str>) -> Result<i32> {
    let cfg = load_config(root, config)?;
    let env = apply_env(&cfg);
    let dry = a.dry_run;
    let d = if dry { "[dry-run] " } else { "" };
    let old = read_current(root, &cfg)?;
    let pfx = cfg.tag_prefix();
    if a.version.is_some() && a.pre.is_some() {
        bail!("--pre and --version don't mix (write the pre-release into --version)");
    }
    let (new, part) = if a.first {
        if a.version.is_some() || a.part.is_some() || a.pre.is_some() {
            bail!("--first releases the current version; it doesn't mix with --version, --major/--minor/--patch or --pre");
        }
        if !tags(root, &pfx)?.is_empty() {
            bail!("--first is only for a project with no {pfx}* tags yet");
        }
        (old.clone(), "first".to_string())
    } else if let Some(v) = &a.version {
        parse_version(v)?;
        (v.clone(), "explicit".to_string())
    } else {
        let part = a.part.clone().unwrap_or_else(|| if a.pre.is_some() { "pre".into() } else { "minor".into() });
        let new = if a.pre.is_some() { bump(&old, a.part.as_deref(), a.pre.as_deref())? } else { bump(&old, Some(&part), None)? };
        (new, part)
    };
    if !a.first && parse_version(&new)? <= parse_version(&old)? {
        bail!("version must increase ({old} -> {new})");
    }
    let tag = format!("{pfx}{new}");
    let date = match &a.date {
        Some(x) => x.clone(),
        None => today(&cfg.str("timezone"))?,
    };
    static DATE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d{4}-\d{2}-\d{2}$").unwrap());
    if !DATE.is_match(&date) {
        bail!("--date {} is not YYYY-MM-DD", py::repr(&date));
    }
    let messages: Vec<String> = a.message.iter().filter(|m| !py::strip(m).is_empty()).cloned().collect();
    if truthy(cfg.get("require_message")) && messages.is_empty() {
        bail!("this project needs a release message");
    }
    let mut title = match messages.first() {
        Some(m) => py::strip(py::splitlines(py::strip(m), false).first().copied().unwrap_or("")).to_string(),
        None => String::new(),
    };
    title = Regex::new(&format!(r"^v?{}\s*[:\-]\s*", regex::escape(&new))).unwrap().replace(&title, "").into_owned();
    static SEC: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!(r"^({}):\s+", ORDER.join("|"))).unwrap());
    title = SEC.replace(&title, "").into_owned();
    let title = py::strip(title.trim_end_matches('.')).to_string();
    let prev = tags(root, &pfx)?;
    let mut ctx: Ctx = crate::version::ctx(&[
        ("version", &new),
        ("old", &old),
        ("tag", &tag),
        ("old_tag", &format!("{pfx}{old}")),
        ("date", &date),
        ("title", &title),
        ("title_cell", &title.replace('|', "/")),
        ("project", &cfg.project()),
        ("tag_prefix", &pfx),
        ("build", ""),
    ]);
    version_ctx(&new, &mut ctx)?;
    let head = preflight(root, &cfg, &tag, &new, a.expect_head.as_deref(), !a.no_fetch)?;
    let henv = hook_env(&env, &ctx, dry);
    let empty = toml::Table::new();
    let hooks = cfg.sub("hooks").unwrap_or(&empty);
    if !a.skip_hooks {
        // Read-only checks: run in --dry-run too.
        run_cmds(root, &strs(hooks.get("pre")), &ctx, &henv, "pre hook", false)?;
    }
    let reqs = required_crates(root, &cfg, &ctx, true)?;
    let req_notes = check_requires_offline(root, &reqs)?;
    let mut plan = plan_files(root, &cfg, &mut ctx)?;
    plan_requires(&mut plan, &reqs)?;
    let henv = hook_env(&env, &ctx, dry);
    let cl = cfg.sub("changelog");
    let section = match &a.section {
        Some(s) => s.clone(),
        None if part == "patch" => "Fixed".into(),
        None => cl.map(|c| get_or(c, "default_section", "Added")).unwrap_or_else(|| "Added".into()),
    };
    let cl_path = cl.map(|c| get_or(c, "path", "CHANGELOG.md"));
    if let (Some(cl), Some(rel)) = (cl, &cl_path) {
        let bullets: Vec<String> =
            if truthy(cl.get("first_message_is_title")) { messages.iter().skip(1).cloned().collect() } else { messages.clone() };
        let text = plan.read(rel)?;
        let rewritten = rewrite_changelog(&text, cl, &ctx, &bullets, &section, a.allow_empty_changelog)?;
        plan.put(rel, rewritten)?;
    }
    let commit_subject = fill(&cfg.str("commit_message"), &ctx, false);
    let body = messages.iter().map(|m| py::strip(m)).collect::<Vec<_>>().join("\n\n");
    let commit_msg = format!("{commit_subject}{}\n", if body.is_empty() { String::new() } else { format!("\n\n{body}") });
    let tag_msg = fill(&cfg.str("tag_message"), &ctx, false).replace(": \n", "\n");
    let tag_msg = py::strip(tag_msg.trim_end_matches([':', ' '])).to_string();
    let stage_extra: Vec<String> = strs(hooks.get("stage")).iter().map(|p| fill(p, &ctx, false)).collect();
    let (remote, branch) = (cfg.str("remote"), cfg.str("branch"));
    let push: Vec<String> =
        vec!["git".into(), "push".into(), "--atomic".into(), remote.clone(), format!("HEAD:refs/heads/{branch}"), format!("refs/tags/{tag}")];

    out!("{d}{} {old} -> {new} ({part}) on {branch} at {}, {date}", cfg.project(), py::head(&head, 12));
    for r in &reqs {
        let ck = r.cksum.as_deref().filter(|c| !c.is_empty()).map(|c| format!(" (checksum {})", py::head(c, 12))).unwrap_or_default();
        out!("{d}requires {} {}: on crates.io{ck}", r.krate(), r.version);
        for n in &req_notes {
            if n.starts_with(&format!("{}:", r.krate())) {
                out!("{d}lock now: {}", n.split_once(": ").map(|x| x.1).unwrap_or(""));
            }
        }
        if let Some(lock) = r.lock() {
            out!("{d}lock: {}; then check {lock}", lock_update_cmd(r, &r.version).join(" "));
        }
    }
    for (rel, (o, n)) in &plan.edits {
        let what = if n.is_none() {
            "delete"
        } else if o.is_none() {
            "create"
        } else {
            "write"
        };
        let note = if o.is_none() || tracked(root, rel)? { "" } else { " (not tracked; written, not committed)" };
        out!("{d}{what} {rel}{note}");
    }
    if !a.skip_hooks {
        for h in strs(hooks.get("post_bump")) {
            out!("{d}post_bump hook: {}", fill(&h, &ctx, false));
        }
    }
    let checks = cfg.sub("checks").map(|c| strs(c.get("commands"))).unwrap_or_default();
    if !a.skip_checks {
        for c in &checks {
            out!("{d}check: {}", fill(c, &ctx, false));
        }
    }
    if !stage_extra.is_empty() {
        out!("{d}stage: {}", stage_extra.join(" "));
    }
    out!("{d}commit: {commit_subject}");
    out!("{d}annotated tag: {tag} ({tag_msg})");
    out!("{d}push: {}", if a.no_push { "skipped (--no-push)".to_string() } else { push.join(" ") });
    if dry {
        for (rel, (o, n)) in &plan.edits {
            show_diff(rel, o.as_deref(), n.as_deref(), 80);
        }
        if let (Some(cl), Some(rel)) = (cl, &cl_path) {
            let text = plan.edits.get(rel).and_then(|e| e.1.clone()).unwrap_or_default();
            out!("\n[dry-run] changelog section:\n{}", changelog_section(&text, &ctx, cl));
        }
        out!("[dry-run] commit message:\n{commit_msg}");
        if !a.skip_crates && !a.no_push && cfg.sub("crates").is_some() {
            let prev_tag = prev.last().map(|p| p.1.as_str());
            if let Err(e) = publish_crates_preview(root, &cfg, prev_tag, Some(&plan.edits)) {
                out!("[dry-run] crates: {e}");
            }
        }
        for n in strs(cfg.get("next")) {
            out!("[dry-run] next: {}", fill(&n, &ctx, false));
        }
        out!("[dry-run] nothing changed");
        return Ok(0);
    }
    if !confirm(&format!("release {} {tag}?", cfg.project()), a.yes)? {
        bail!("not confirmed; nothing changed");
    }

    let mut stage: Vec<String> = vec![];
    for (rel, (o, n)) in &plan.edits {
        if (o.is_none() && n.is_some()) || tracked(root, rel)? {
            stage.push(rel.clone());
        }
    }
    for r in &reqs {
        if let Some(lock) = r.lock() {
            if !stage.contains(&lock) && tracked(root, &lock)? {
                stage.push(lock);
            }
        }
    }
    interrupt::install();
    let applied = apply(root, &plan, &reqs, &env, hooks, &checks, &ctx, &henv, a, &head, &stage, &stage_extra, &commit_msg);
    if let Err(e) = applied {
        // The tree was clean at the start (preflight), so this only drops the release's own edits.
        let _ = git_try(root, &["reset", "--quiet", "--hard", &head]);
        for (rel, (o, _)) in &plan.edits {
            let p = root.join(rel);
            let is_tracked = tracked(root, rel).unwrap_or(true);
            if o.is_none() && p.is_file() && !is_tracked {
                let _ = fs::remove_file(&p);
            } else if let (Some(o), false) = (o, is_tracked) {
                if let Some(parent) = p.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::write(&p, o);
            }
        }
        let left = git_try(root, &["status", "--porcelain"]).map(|r| py::strip(&r.stdout).to_string()).unwrap_or_default();
        let extra = if left.is_empty() { String::new() } else { format!(" (untracked files left by hooks:\n{left})") };
        eprintln!("release: stopped before the commit; restored {}{extra}", py::head(&head, 12));
        return Err(e);
    }
    let commit = py::strip(&git(root, &["rev-parse", "HEAD"])?.stdout).to_string();
    if py::strip(&git(root, &["rev-parse", "HEAD~1"])?.stdout) != head {
        bail!("the release commit {} is not on top of {}; not tagging", py::head(&commit, 12), py::head(&head, 12));
    }
    out!("committed {} {commit_subject}", py::head(&commit, 12));
    git(root, &["tag", "-a", &tag, "-m", &tag_msg])?;
    out!("tagged {tag}");
    if a.no_push {
        out!("not pushed; push with: {}", push.join(" "));
        return Ok(0);
    }
    let mut p = Command::new("git");
    p.arg("-C").arg(root).args(&push[1..]);
    if status(&mut p)? != 0 {
        bail!("push failed; {tag} and the commit are local. Retry: {}", push.join(" "));
    }
    out!("pushed {branch} and {tag}");
    if !a.skip_crates && cfg.sub("crates").is_some() {
        publish_crates(root, &cfg, &env, &tag, prev.last().map(|p| p.1.as_str()), false, a.yes)?;
    }
    if !a.skip_hooks {
        run_cmds(root, &strs(hooks.get("post_push")), &ctx, &henv, "post_push hook", false)?;
    }
    for n in strs(cfg.get("next")) {
        out!("next: {}", fill(&n, &ctx, false));
    }
    Ok(0)
}

#[allow(clippy::too_many_arguments)]
fn apply(
    root: &Path,
    plan: &Plan,
    reqs: &[crate::crates::Required],
    env: &std::collections::HashMap<String, String>,
    hooks: &toml::Table,
    checks: &[String],
    ctx: &Ctx,
    henv: &std::collections::HashMap<String, String>,
    a: &CutArgs,
    head: &str,
    stage: &[String],
    stage_extra: &[String],
    commit_msg: &str,
) -> Result<()> {
    let io = |e: std::io::Error, p: &Path| ReleaseError(py::os_error(&e, p));
    for (rel, (_, n)) in &plan.edits {
        let p = root.join(rel);
        match n {
            None => {
                fs::remove_file(&p).map_err(|e| io(e, &p))?;
                if let Some(parent) = p.parent() {
                    let _ = fs::remove_dir(parent);
                }
            }
            Some(text) => {
                if let Some(parent) = p.parent() {
                    fs::create_dir_all(parent).map_err(|e| io(e, parent))?;
                }
                fs::write(&p, text).map_err(|e| io(e, &p))?;
            }
        }
    }
    interrupt::check()?;
    for r in reqs {
        if r.lock().is_some() {
            let cmd = lock_update_cmd(r, &r.version);
            out!("lock: {}", cmd.join(" "));
            let mut c = Command::new(&cmd[0]);
            c.args(&cmd[1..]).current_dir(root).env_clear().envs(env);
            let code = status(&mut c)?;
            interrupt::check()?;
            if code != 0 {
                bail!("failed: {}", cmd.join(" "));
            }
            verify_required_lock(root, r, &r.version, r.cksum.as_deref())?;
            out!("lock: {} {} from crates.io, checksum matches", r.krate(), r.version);
        }
    }
    if !a.skip_hooks {
        run_cmds(root, &strs(hooks.get("post_bump")), ctx, henv, "post_bump hook", false)?;
    }
    if !a.skip_checks {
        run_cmds(root, checks, ctx, henv, "check", false)?;
    }
    if py::strip(&git(root, &["rev-parse", "HEAD"])?.stdout) != head {
        bail!("HEAD moved while preparing the release");
    }
    if !stage.is_empty() {
        let mut args = vec!["add", "--"];
        args.extend(str_args(stage));
        git(root, &args)?;
    }
    let mut extra = vec![];
    for p in stage_extra {
        if root.join(p).exists() || !py::strip(&git(root, &["ls-files", "--", p])?.stdout).is_empty() {
            extra.push(p.clone());
        }
    }
    if !extra.is_empty() {
        let mut args = vec!["add", "-A", "--"];
        args.extend(str_args(&extra));
        git(root, &args)?;
    }
    let st = git(root, &["status", "--porcelain", "--untracked-files=no"])?.stdout;
    let stray: Vec<&str> = py::splitlines(&st, false).into_iter().filter(|l| l.get(1..2).unwrap_or("") != " ").collect();
    if !stray.is_empty() {
        bail!("files changed outside the release set (add them to hooks.stage):\n{}", stray.join("\n"));
    }
    interrupt::check()?;
    let r = git_out(root, &["commit", "--quiet", "-F", "-"], Some(commit_msg))?;
    if !r.ok() {
        let m = if r.stderr.is_empty() { &r.stdout } else { &r.stderr };
        return Err(err!("git commit failed: {}", py::strip(m)));
    }
    Ok(())
}
