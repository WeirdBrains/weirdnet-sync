//! Patterns written in release.toml are Python `re` patterns (`(?P<v>...)`, lookarounds,
//! `\g<1>` in replacements). They run on `fancy-regex`, which accepts that syntax.

use fancy_regex::{Captures, Regex};

use crate::err;
use crate::error::Result;
use crate::py;

/// Compile a release.toml pattern; `multiline` is Python's `re.M`.
pub fn compile(pattern: &str, multiline: bool) -> Result<Regex> {
    let src = if multiline { format!("(?m){pattern}") } else { pattern.to_string() };
    Regex::new(&src).map_err(|e| err!("bad pattern {}: {e}", py::repr(pattern)))
}

fn fail(e: fancy_regex::Error) -> crate::error::ReleaseError {
    err!("pattern failed: {e}")
}

pub fn search<'t>(rx: &Regex, text: &'t str) -> Result<Option<Captures<'t>>> {
    rx.captures(text).map_err(fail)
}

pub fn is_match(rx: &Regex, text: &str) -> Result<bool> {
    rx.is_match(text).map_err(fail)
}

/// `len(rx.findall(text))`.
pub fn count(rx: &Regex, text: &str) -> Result<usize> {
    let mut n = 0;
    for m in rx.find_iter(text) {
        m.map_err(fail)?;
        n += 1;
    }
    Ok(n)
}

/// `m.group(name)`: a named group, or "" when it did not take part.
pub fn group(c: &Captures, name: &str) -> Result<Option<String>> {
    if let Ok(i) = name.parse::<usize>() {
        if i >= c.len() {
            return Err(err!("invalid group reference {i}"));
        }
        return Ok(c.get(i).map(|m| m.as_str().to_string()));
    }
    Ok(c.name(name).map(|m| m.as_str().to_string()))
}

/// Python's `match.expand(template)` for the escapes a template can hold: `\\` and `\g<name>`
/// (the release flow doubles every other backslash before expanding).
pub fn expand(rx: &Regex, c: &Captures, template: &str) -> Result<String> {
    let mut out = String::new();
    let mut it = template.char_indices().peekable();
    while let Some((i, ch)) = it.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match it.peek().map(|&(_, c)| c) {
            Some('\\') => {
                it.next();
                out.push('\\');
            }
            Some('g') if template[i + 2..].starts_with('<') => {
                let rest = &template[i + 3..];
                let Some(end) = rest.find('>') else {
                    return Err(err!("missing >, unterminated name"));
                };
                let name = &rest[..end];
                let named = c.name(name).map(|m| m.as_str().to_string());
                let v = match name.parse::<usize>() {
                    Ok(_) => group(c, name)?,
                    Err(_) if named.is_some() || rx.capture_names().any(|n| n == Some(name)) => named,
                    Err(_) => {
                        // A group that exists but did not match is "", an unknown name an error.
                        return Err(err!("unknown group name {}", py::repr(name)));
                    }
                };
                out.push_str(&v.unwrap_or_default());
                let skip = 3 + end + 1;
                let target = i + skip;
                while let Some(&(j, _)) = it.peek() {
                    if j >= target {
                        break;
                    }
                    it.next();
                }
            }
            Some(other) => {
                it.next();
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    Ok(out)
}

/// `rx.sub(lambda m: m.expand(template), text, count=count)` (count 0: all).
pub fn sub_expand(rx: &Regex, template: &str, text: &str, count: usize) -> Result<String> {
    let mut out = String::new();
    let mut last = 0;
    for (n, c) in rx.captures_iter(text).enumerate() {
        if count != 0 && n >= count {
            break;
        }
        let c = c.map_err(fail)?;
        let m = c.get(0).unwrap();
        out.push_str(&text[last..m.start()]);
        out.push_str(&expand(rx, &c, template)?);
        last = m.end();
    }
    out.push_str(&text[last..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_python_group_references() {
        let rx = compile(r#"^(\.TH .*"demo )\d+\.\d+\.\d+""#, true).unwrap();
        let text = ".TH DEMO 1 \"2026\" \"demo 1.2.3\"\n";
        let out = sub_expand(&rx, "\\g<1>1.3.0\"", text, 0).unwrap();
        assert_eq!(out, ".TH DEMO 1 \"2026\" \"demo 1.3.0\"\n");
        let rx = compile(r"v(?P<v>\d+)", false).unwrap();
        assert_eq!(sub_expand(&rx, "w\\g<v>\\\\", "v12 v3", 1).unwrap(), "w12\\ v3");
    }
}
