//! Small pieces of Python's standard library that the release flow's output depends on, so the
//! Rust tool prints and matches exactly what the Python reference did: `repr()` of strings and
//! lists, `str.splitlines()`, universal-newline reads, `shlex.quote`, `fnmatch`, `glob.glob`,
//! `shutil.which` and pathlib-style joins.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use crate::error::{ReleaseError, Result};

/// Python `repr()` of a str.
pub fn repr(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if !printable(c) => {
                let n = c as u32;
                if n < 0x100 {
                    out.push_str(&format!("\\x{n:02x}"));
                } else if n < 0x10000 {
                    out.push_str(&format!("\\u{n:04x}"));
                } else {
                    out.push_str(&format!("\\U{n:08x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

fn printable(c: char) -> bool {
    if c == ' ' {
        return true;
    }
    !(c.is_control() || c.is_whitespace() || matches!(c as u32, 0xad | 0x200b..=0x200f | 0x2028..=0x202e | 0xfeff))
}

/// Python `repr()` of a list of str: `['a', 'b']`.
pub fn repr_list<S: AsRef<str>>(items: &[S]) -> String {
    let parts: Vec<String> = items.iter().map(|s| repr(s.as_ref())).collect();
    format!("[{}]", parts.join(", "))
}

/// Python `repr()` of an optional str (`None` or `'x'`).
pub fn repr_opt(s: Option<&str>) -> String {
    s.map(repr).unwrap_or_else(|| "None".into())
}

/// Python `str()` of an optional str (`None` or `x`).
pub fn str_opt(s: Option<&str>) -> String {
    s.map(str::to_string).unwrap_or_else(|| "None".into())
}

fn is_line_break(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

/// Python `str.splitlines(keepends)`.
pub fn splitlines(s: &str, keepends: bool) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut it = s.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        if is_line_break(c) {
            let mut end = i + c.len_utf8();
            if c == '\r' {
                if let Some(&(_, '\n')) = it.peek() {
                    it.next();
                    end += 1;
                }
            }
            out.push(if keepends { &s[start..end] } else { &s[start..i] });
            start = end;
        }
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

/// Python `str.isspace()` for one character.
pub fn is_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
}

/// Python `str.strip()`.
pub fn strip(s: &str) -> &str {
    s.trim_matches(is_space)
}

/// Python `str.split()` (no separator).
pub fn split_ws(s: &str) -> Vec<&str> {
    s.split(is_space).filter(|x| !x.is_empty()).collect()
}

/// The first `n` characters (Python `s[:n]`).
pub fn head(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

/// The last `n` characters (Python `s[-n:]`).
pub fn tail(s: &str, n: usize) -> &str {
    let count = s.chars().count();
    if count <= n {
        return s;
    }
    match s.char_indices().nth(count - n) {
        Some((i, _)) => &s[i..],
        None => s,
    }
}

/// Text decoded the way Python's `text=True` / `read_text()` does: UTF-8 with universal
/// newlines (`\r\n` and `\r` become `\n`).
pub fn universal(s: &str) -> String {
    if !s.contains('\r') {
        return s.to_string();
    }
    s.replace("\r\n", "\n").replace('\r', "\n")
}

/// `OSError` text as Python prints it: `[Errno 2] No such file or directory: 'PATH'`.
pub fn os_error(e: &io::Error, path: &Path) -> String {
    let msg = e.to_string();
    let msg = match msg.rfind(" (os error ") {
        Some(i) => msg[..i].to_string(),
        None => msg,
    };
    match e.raw_os_error() {
        Some(n) => format!("[Errno {n}] {msg}: {}", repr(&path.to_string_lossy())),
        None => format!("{msg}: {}", repr(&path.to_string_lossy())),
    }
}

/// `Path.read_text(encoding="utf-8")`: universal newlines, strict UTF-8.
pub fn read_text(path: &Path) -> Result<String> {
    let bytes = fs::read(path).map_err(|e| ReleaseError(os_error(&e, path)))?;
    let text = String::from_utf8(bytes).map_err(|_| ReleaseError(format!("{}: not UTF-8 text", path.display())))?;
    Ok(universal(&text))
}

/// `Path.read_text()` that reports the raw `io::Error` (for callers that turn it into a note).
pub fn try_read_text(path: &Path) -> io::Result<String> {
    let bytes = fs::read(path)?;
    let text = String::from_utf8(bytes).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not UTF-8 text"))?;
    Ok(universal(&text))
}

pub fn write_text(path: &Path, text: &str) -> Result<()> {
    fs::write(path, text).map_err(|e| ReleaseError(os_error(&e, path)))
}

/// `shlex.quote`.
pub fn shlex_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".into();
    }
    let safe = s.chars().all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c));
    if safe {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

/// `fnmatch.fnmatch` on POSIX (case-sensitive; `*` and `?` match any character).
/// A `[...]` class: (ranges, negated, index after `]`).
type Class = (Vec<(char, char)>, bool, usize);

pub fn fnmatch(name: &str, pat: &str) -> bool {
    let n: Vec<char> = name.chars().collect();
    let p: Vec<char> = pat.chars().collect();
    fn class(p: &[char], i: usize) -> Option<Class> {
        // p[i] == '['; returns (ranges, negated, index after ']').
        let mut j = i + 1;
        let mut neg = false;
        if j < p.len() && p[j] == '!' {
            neg = true;
            j += 1;
        }
        let start = j;
        if j < p.len() && p[j] == ']' {
            j += 1;
        }
        while j < p.len() && p[j] != ']' {
            j += 1;
        }
        if j >= p.len() {
            return None;
        }
        let body = &p[start..j];
        let mut ranges = Vec::new();
        let mut k = 0;
        while k < body.len() {
            if k + 2 < body.len() && body[k + 1] == '-' {
                if body[k] <= body[k + 2] {
                    ranges.push((body[k], body[k + 2]));
                }
                k += 3;
            } else {
                ranges.push((body[k], body[k]));
                k += 1;
            }
        }
        Some((ranges, neg, j + 1))
    }
    fn go(n: &[char], p: &[char], ni: usize, pi: usize) -> bool {
        if pi == p.len() {
            return ni == n.len();
        }
        match p[pi] {
            '*' => (ni..=n.len()).any(|k| go(n, p, k, pi + 1)),
            '?' => ni < n.len() && go(n, p, ni + 1, pi + 1),
            '[' => match class(p, pi) {
                Some((ranges, neg, next)) => {
                    if ni >= n.len() {
                        return false;
                    }
                    let c = n[ni];
                    let hit = ranges.iter().any(|&(a, b)| a <= c && c <= b);
                    hit != neg && go(n, p, ni + 1, next)
                }
                None => ni < n.len() && n[ni] == '[' && go(n, p, ni + 1, pi + 1),
            },
            c => ni < n.len() && n[ni] == c && go(n, p, ni + 1, pi + 1),
        }
    }
    go(&n, &p, 0, 0)
}

pub fn has_magic(s: &str) -> bool {
    s.contains(['*', '?', '['])
}

fn split_path(p: &str) -> (&str, &str) {
    match p.rfind('/') {
        Some(i) => {
            let head = &p[..=i];
            let trimmed = head.trim_end_matches('/');
            (if trimmed.is_empty() { head } else { trimmed }, &p[i + 1..])
        }
        None => ("", p),
    }
}

fn join_str(dir: &str, name: &str) -> String {
    if dir.is_empty() || dir.ends_with('/') { format!("{dir}{name}") } else { format!("{dir}/{name}") }
}

fn lexists(p: &str) -> bool {
    fs::symlink_metadata(p).is_ok()
}

/// `glob.glob(pathname)` (not recursive; `**` acts like `*`), in directory-listing order.
pub fn glob(pathname: &str) -> Vec<String> {
    iglob(pathname, false)
}

fn iglob(pathname: &str, dironly: bool) -> Vec<String> {
    let (dirname, basename) = split_path(pathname);
    if !has_magic(pathname) {
        if !basename.is_empty() {
            if lexists(pathname) {
                return vec![pathname.to_string()];
            }
        } else if Path::new(dirname).is_dir() {
            return vec![pathname.to_string()];
        }
        return vec![];
    }
    let dirs: Vec<String> = if dirname.is_empty() {
        vec![String::new()]
    } else if dirname != pathname && has_magic(dirname) {
        iglob(dirname, true)
    } else {
        vec![dirname.to_string()]
    };
    let mut out = Vec::new();
    for d in dirs {
        let names = if has_magic(basename) { glob1(&d, basename, dironly) } else { glob0(&d, basename) };
        for n in names {
            out.push(if d.is_empty() { n } else { join_str(&d, &n) });
        }
    }
    out
}

fn glob1(dir: &str, pattern: &str, dironly: bool) -> Vec<String> {
    let listdir = if dir.is_empty() { "." } else { dir };
    let Ok(rd) = fs::read_dir(listdir) else {
        return vec![];
    };
    let mut names = Vec::new();
    for e in rd.flatten() {
        if dironly && !e.path().is_dir() {
            continue;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        if !pattern.starts_with('.') && name.starts_with('.') {
            continue;
        }
        if fnmatch(&name, pattern) {
            names.push(name);
        }
    }
    names
}

fn glob0(dir: &str, basename: &str) -> Vec<String> {
    if basename.is_empty() {
        if Path::new(dir).is_dir() {
            return vec![basename.to_string()];
        }
    } else if lexists(&join_str(if dir.is_empty() { "." } else { dir }, basename)) {
        return vec![basename.to_string()];
    }
    vec![]
}

/// A path the way pathlib spells it: `.` components and repeated or trailing slashes dropped.
pub fn norm(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// pathlib's `str(path)`: `.` for an empty path.
pub fn display(p: &Path) -> String {
    let n = norm(p);
    let s = n.to_string_lossy().replace('\\', "/");
    if s.is_empty() { ".".into() } else { s }
}

/// `PurePath(a) / b ...`, as a POSIX string.
pub fn join(parts: &[&str]) -> String {
    let mut p = PathBuf::new();
    for x in parts {
        p.push(x);
    }
    display(&p)
}

/// pathlib's ordering of paths: by their parts.
pub fn path_cmp(a: &Path, b: &Path) -> std::cmp::Ordering {
    let pa: Vec<_> = norm(a).components().map(|c| c.as_os_str().to_owned()).collect();
    let pb: Vec<_> = norm(b).components().map(|c| c.as_os_str().to_owned()).collect();
    pa.cmp(&pb)
}

/// Every path below `dir` (pathlib's `rglob("*")`: hidden files included, symlinked
/// directories not followed).
pub fn rglob(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    fn walk(d: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = fs::read_dir(d) else { return };
        for e in rd.flatten() {
            let p = e.path();
            out.push(p.clone());
            let is_real_dir = fs::symlink_metadata(&p).map(|m| m.is_dir()).unwrap_or(false);
            if is_real_dir {
                walk(&p, out);
            }
        }
    }
    walk(dir, &mut out);
    out.sort_by(|a, b| path_cmp(a, b));
    out
}

/// `shutil.which`.
pub fn which(cmd: &str) -> Option<PathBuf> {
    fn executable(p: &Path) -> bool {
        let Ok(m) = fs::metadata(p) else { return false };
        if !m.is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            m.permissions().mode() & 0o111 != 0
        }
        #[cfg(not(unix))]
        {
            true
        }
    }
    if cmd.contains('/') {
        let p = PathBuf::from(cmd);
        return executable(&p).then_some(p);
    }
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let p = dir.join(cmd);
        if executable(&p) {
            return Some(p);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{cmd}.exe"));
            if executable(&exe) {
                return Some(exe);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repr_matches_python() {
        assert_eq!(repr("a"), "'a'");
        assert_eq!(repr("it's"), "\"it's\"");
        assert_eq!(repr("a'b\"c"), "'a\\'b\"c'");
        assert_eq!(repr("x\ny\\"), "'x\\ny\\\\'");
        assert_eq!(repr_list(&["a", "b"]), "['a', 'b']");
        assert_eq!(repr_list::<&str>(&[]), "[]");
    }

    #[test]
    fn splitlines_matches_python() {
        assert_eq!(splitlines("a\nb\r\nc\rd", false), vec!["a", "b", "c", "d"]);
        assert_eq!(splitlines("a\n\nb\n", true), vec!["a\n", "\n", "b\n"]);
        assert_eq!(splitlines("", false), Vec::<&str>::new());
        assert_eq!(splitlines("x\x0cy", false), vec!["x", "y"]);
    }

    #[test]
    fn shlex_and_fnmatch() {
        assert_eq!(shlex_quote(""), "''");
        assert_eq!(shlex_quote("a/b-c.d"), "a/b-c.d");
        assert_eq!(shlex_quote("$KEY"), "'$KEY'");
        assert_eq!(shlex_quote("it's"), "'it'\"'\"'s'");
        assert!(fnmatch("demo-1.0-amd64.pkg", "demo-1.0-*.pkg"));
        assert!(!fnmatch("demo-1.0-amd64.pkg", "demo-1.1-*.pkg"));
        assert!(fnmatch("a1", "a[0-9]"));
        assert!(!fnmatch("a1", "a[!0-9]"));
        assert!(fnmatch("a[", "a["));
        assert!(fnmatch("x?", "x?"));
    }

    #[test]
    fn heads_and_tails() {
        assert_eq!(head("héllo", 2), "hé");
        assert_eq!(tail("héllo", 3), "llo");
        assert_eq!(tail("ab", 5), "ab");
        assert_eq!(join(&[".", "crates/a", "Cargo.toml"]), "crates/a/Cargo.toml");
        assert_eq!(display(Path::new("")), ".");
    }
}
