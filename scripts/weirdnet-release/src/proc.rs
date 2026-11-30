//! Running git, hooks and other programs.

use std::collections::HashMap;
use std::io::{IsTerminal, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use crate::error::Result;
use crate::version::{Ctx, fill, parse_version};
use crate::{bail, err, py};

pub struct Out {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Out {
    pub fn ok(&self) -> bool {
        self.code == 0
    }
}

fn code_of(s: std::process::ExitStatus) -> i32 {
    if let Some(c) = s.code() {
        return c;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = s.signal() {
            return -sig;
        }
    }
    -1
}

/// Run and capture (Python `capture_output=True, text=True`).
pub fn capture(cmd: &mut Command, input: Option<&str>) -> Result<Out> {
    let prog = cmd.get_program().to_string_lossy().into_owned();
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.stdin(if input.is_some() { Stdio::piped() } else { Stdio::inherit() });
    let mut child = cmd.spawn().map_err(|e| err!("{prog}: {}", py::os_error(&e, Path::new(&prog))))?;
    if let Some(text) = input {
        let mut stdin = child.stdin.take().unwrap();
        let text = text.to_string();
        std::thread::spawn(move || {
            let _ = stdin.write_all(text.as_bytes());
        });
    }
    let o = child.wait_with_output().map_err(|e| err!("{prog}: {e}"))?;
    Ok(Out {
        code: code_of(o.status),
        stdout: py::universal(&String::from_utf8_lossy(&o.stdout)),
        stderr: py::universal(&String::from_utf8_lossy(&o.stderr)),
    })
}

/// Run with inherited stdout/stderr; the exit code.
pub fn status(cmd: &mut Command) -> Result<i32> {
    let prog = cmd.get_program().to_string_lossy().into_owned();
    let s = cmd.status().map_err(|e| err!("{prog}: {}", py::os_error(&e, Path::new(&prog))))?;
    Ok(code_of(s))
}

pub fn git_out(root: &Path, args: &[&str], input: Option<&str>) -> Result<Out> {
    let mut c = Command::new("git");
    c.arg("-C").arg(root).args(args);
    capture(&mut c, input)
}

/// `git -C ROOT ARGS`, failing with git's message.
pub fn git(root: &Path, args: &[&str]) -> Result<Out> {
    let r = git_out(root, args, None)?;
    if !r.ok() {
        let msg = if r.stderr.is_empty() { &r.stdout } else { &r.stderr };
        bail!("git {} failed: {}", args.join(" "), py::strip(msg));
    }
    Ok(r)
}

/// `git ...` that may fail.
pub fn git_try(root: &Path, args: &[&str]) -> Result<Out> {
    git_out(root, args, None)
}

/// Release tags, oldest first: (key, tag).
pub fn tags(root: &Path, prefix: &str) -> Result<Vec<(crate::version::Key, String)>> {
    let pat = format!("{prefix}*");
    let r = git(root, &["tag", "--list", &pat])?;
    let mut got = vec![];
    for t in py::split_ws(&r.stdout) {
        if let Some(rest) = t.strip_prefix(prefix) {
            if let Ok(k) = parse_version(rest) {
                got.push((k, t.to_string()));
            }
        }
    }
    got.sort();
    Ok(got)
}

pub fn tracked(root: &Path, rel: &str) -> Result<bool> {
    Ok(git_try(root, &["ls-files", "--error-unmatch", "--", rel])?.ok())
}

pub fn run_cmds(root: &Path, cmds: &[String], ctx: &Ctx, env: &HashMap<String, String>, label: &str, dry: bool) -> Result<()> {
    for c in cmds {
        let cmd = fill(c, ctx, false);
        if dry {
            crate::out!("[dry-run] {label}: {cmd}");
            continue;
        }
        crate::out!("{label}: {cmd}");
        let mut p = Command::new("bash");
        p.arg("-c").arg(&cmd).current_dir(root).env_clear().envs(env);
        let code = status(&mut p)?;
        crate::interrupt::check()?;
        if code != 0 {
            bail!("{label} failed ({code}): {cmd}");
        }
    }
    Ok(())
}

pub fn hook_env(env: &HashMap<String, String>, ctx: &Ctx, dry: bool) -> HashMap<String, String> {
    let mut e = env.clone();
    for k in ["version", "old", "tag", "old_tag", "date", "title", "build", "project", "pkgver", "debver"] {
        if let Some(v) = ctx.get(k) {
            e.insert(format!("RELEASE_{}", k.to_uppercase()), v.clone());
        }
    }
    if let Some(p) = ctx.get("prerelease") {
        e.insert("RELEASE_PRERELEASE".into(), if p == "true" { "1" } else { "0" }.into());
    }
    e.insert("RELEASE_DRY_RUN".into(), if dry { "1" } else { "0" }.into());
    e
}

pub fn confirm(question: &str, yes: bool) -> Result<bool> {
    if yes {
        return Ok(true);
    }
    if !std::io::stdin().is_terminal() {
        bail!("not a terminal: pass --yes to confirm");
    }
    print!("{question} [Y/n] ");
    let _ = std::io::stdout().flush();
    let mut ans = String::new();
    std::io::stdin().read_line(&mut ans).map_err(|e| err!("{e}"))?;
    let ans = py::strip(&ans).to_lowercase();
    Ok(matches!(ans.as_str(), "" | "y" | "yes"))
}

/// The program named by an environment variable (e.g. WEIRDNET_RELEASE_CARGO), or a default.
pub fn tool(var: &str, default: &str) -> String {
    std::env::var(var).unwrap_or_else(|_| default.to_string())
}
