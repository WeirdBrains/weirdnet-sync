//! The changelog: moving `Unreleased` notes (and release messages) under the new version.

use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;
use toml::Table;

use crate::config::{get_or, strs};
use crate::error::Result;
use crate::version::{Ctx, ORDER, fill};
use crate::{bail, py};

fn rx(p: &str) -> Regex {
    Regex::new(p).unwrap()
}

static H3: LazyLock<Regex> = LazyLock::new(|| rx(r"^###\s+(.+?)\s*$"));
static BULLET: LazyLock<Regex> = LazyLock::new(|| rx(r"^[-*]\s+"));
static H2: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^## "));

pub type Heads = IndexMap<String, Vec<String>>;

/// (text before any `###` heading, items under each heading).
pub fn blocks(text: &str) -> (Vec<String>, Heads) {
    let mut pre: Vec<String> = vec![];
    let mut heads: Heads = IndexMap::new();
    let mut cur: Option<String> = None;
    let mut item: Option<Vec<String>> = None;
    fn close(item: &mut Option<Vec<String>>, cur: &Option<String>, pre: &mut Vec<String>, heads: &mut Heads) {
        if let Some(lines) = item.take() {
            let body = lines.join("\n").trim_end_matches(py::is_space).to_string();
            if !body.is_empty() {
                match cur {
                    None => pre.push(body),
                    Some(h) => heads.get_mut(h).unwrap().push(body),
                }
            }
        }
    }
    for line in py::splitlines(text, false) {
        if let Some(h) = H3.captures(line) {
            close(&mut item, &cur, &mut pre, &mut heads);
            let name = h[1].to_string();
            heads.entry(name.clone()).or_default();
            cur = Some(name);
        } else if BULLET.is_match(line) {
            close(&mut item, &cur, &mut pre, &mut heads);
            item = Some(vec![format!("- {}", BULLET.replace(line, ""))]);
        } else if py::strip(line).is_empty() {
            if let Some(i) = item.as_mut() {
                i.push(String::new());
            }
        } else if let Some(i) = item.as_mut() {
            i.push(line.to_string());
        } else {
            item = Some(vec![line.to_string()]);
        }
    }
    close(&mut item, &cur, &mut pre, &mut heads);
    (pre, heads)
}

/// Release messages as changelog items. `### Heading` blocks and `- ` bullets are used as
/// written; `Fixed: text` / `Changed: text` pick a section; plain text is one bullet.
pub fn message_blocks(messages: &[String], section: &str) -> Heads {
    static H3ANY: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^###\s"));
    static BUL: LazyLock<Regex> = LazyLock::new(|| rx(r"^[-*]\s"));
    static SEC: LazyLock<Regex> = LazyLock::new(|| rx(&format!(r"(?s)^({}):\s+(.*)$", ORDER.join("|"))));
    let mut heads: Heads = IndexMap::new();
    for msg in messages {
        let text = py::strip(msg);
        if text.is_empty() {
            continue;
        }
        if H3ANY.is_match(text) || BUL.is_match(text) {
            let (pre, hs) = blocks(text);
            if !pre.is_empty() {
                heads.entry(section.to_string()).or_default().extend(pre);
            }
            for (h, items) in hs {
                heads.entry(h).or_default().extend(items);
            }
            continue;
        }
        let (sec, body) = match SEC.captures(text) {
            Some(c) => (c[1].to_string(), c[2].to_string()),
            None => (section.to_string(), text.to_string()),
        };
        let body = py::split_ws(&body).join(" ");
        let mut chars = body.chars();
        let first: String = chars.next().map(|c| c.to_uppercase().collect()).unwrap_or_default();
        heads.entry(sec).or_default().push(format!("- {first}{}", chars.as_str()));
    }
    heads
}

fn order_index(h: &str) -> usize {
    ORDER.iter().position(|o| *o == h).unwrap_or(ORDER.len())
}

pub fn merge(old: &Heads, new: &Heads) -> Heads {
    let mut res: Heads = old.clone();
    for (h, items) in new {
        let dst = res.entry(h.clone()).or_default();
        for i in items {
            if !dst.contains(i) {
                dst.push(i.clone());
            }
        }
    }
    let mut rest: Vec<String> = res.keys().filter(|h| !old.contains_key(*h)).cloned().collect();
    rest.sort_by_key(|h| order_index(h));
    let mut out: Heads = IndexMap::new();
    for h in old.keys().cloned().chain(rest) {
        if !res[&h].is_empty() {
            out.insert(h.clone(), res[&h].clone());
        }
    }
    out
}

fn style_defaults(cl: &Table) -> (String, String, String) {
    let style = get_or(cl, "style", "keepachangelog");
    let kac = style == "keepachangelog";
    let unrel = get_or(cl, "unreleased", if kac { "## [Unreleased]" } else { "## Unreleased" });
    let heading = get_or(cl, "heading", if kac { "## [{version}] - {date}" } else { "## v{version} ({date})" });
    (style, unrel, heading)
}

pub fn rewrite_changelog(text: &str, cl: &Table, ctx: &Ctx, messages: &[String], section: &str, allow_empty: bool) -> Result<String> {
    let (style, unrel, heading) = style_defaults(cl);
    let heading = fill(&heading, ctx, false);
    let unrel_rx = rx(&format!(r"(?m)^{}[ \t]*\n", regex::escape(&unrel)));
    let mut text = text.to_string();
    if unrel_rx.find(&text).is_none() {
        // No Unreleased heading yet: start an empty one above the first release section.
        let at = H2.find(&text).map(|m| m.start()).unwrap_or(text.len());
        text = format!("{}{unrel}\n\n{}", &text[..at], &text[at..]);
    }
    let m = unrel_rx.find(&text).unwrap();
    let stem = heading.split(" - ").next().unwrap_or("").split(" (").next().unwrap_or("");
    if rx(&format!(r"(?m)^{}(\s|$)", regex::escape(stem))).is_match(&text) {
        bail!("the changelog already has a {} section", ctx.get("version").map(String::as_str).unwrap_or(""));
    }
    let nxt = H2.find(&text[m.end()..]);
    let end = nxt.map(|n| m.end() + n.start()).unwrap_or(text.len());
    let body = &text[m.end()..end];
    let block = if style == "raw" {
        let notes = body.trim_matches('\n');
        if py::strip(notes).is_empty() && !allow_empty {
            bail!("`{unrel}` is empty: add notes, or pass --allow-empty-changelog");
        }
        let mut lines = vec![heading.clone()];
        lines.extend(strs(cl.get("intro")).iter().map(|l| fill(l, ctx, false)));
        if !py::strip(notes).is_empty() {
            lines.push(notes.to_string());
        }
        format!("{unrel}\n\n{}\n\n", lines.join("\n"))
    } else {
        let (pre, heads) = blocks(body);
        let heads = merge(&heads, &message_blocks(messages, section));
        if pre.is_empty() && !heads.values().any(|v| !v.is_empty()) && !allow_empty {
            bail!("no changelog notes: add them under `{unrel}` or pass a message");
        }
        let mut parts = vec![format!("{unrel}\n\n{heading}\n")];
        if !pre.is_empty() {
            parts.push(format!("\n{}\n", pre.join("\n\n")));
        }
        for (h, items) in &heads {
            parts.push(format!("\n### {h}\n\n{}\n", items.join("\n")));
        }
        parts.concat() + if nxt.is_some() { "\n" } else { "" }
    };
    let mut res = format!("{}{block}{}", &text[..m.start()], &text[end..]);
    if let Some(url) = cl.get("links").map(crate::config::s).filter(|u| !u.is_empty()) {
        let url = url.trim_end_matches('/');
        let lrx = rx(&format!(r"(?m)^\[Unreleased\]: {}/compare/(\S+)\.\.\.HEAD$", regex::escape(url)));
        let Some(lm) = lrx.captures(&res) else {
            bail!("changelog has no `[Unreleased]: {url}/compare/...HEAD` link");
        };
        let prev = lm[1].to_string();
        let whole = lm.get(0).unwrap();
        let (tag, version) = (&ctx["tag"], &ctx["version"]);
        res = format!(
            "{}[Unreleased]: {url}/compare/{tag}...HEAD\n[{version}]: {url}/compare/{prev}...{tag}{}",
            &res[..whole.start()],
            &res[whole.end()..]
        );
    }
    Ok(res)
}

/// The new version's section, for the dry run.
pub fn changelog_section(text: &str, ctx: &Ctx, cl: &Table) -> String {
    let (_, _, heading) = style_defaults(cl);
    let heading = fill(&heading, ctx, false);
    let Some(i) = text.find(&heading) else {
        return String::new();
    };
    let after = i + heading.len();
    let end = H2.find(&text[after..]).map(|n| after + n.start()).unwrap_or(text.len());
    format!("{}\n", text[i..end].trim_end_matches(py::is_space))
}

/// The body of the changelog section for VERSION (keepachangelog `## [V]` or raw `## vV`).
pub fn changelog_notes(text: &str, version: &str) -> String {
    let re = rx(&format!(r"(?m)^## \[?v?{}\]?(?:[ (].*)?$", regex::escape(version)));
    let Some(m) = re.find(text) else {
        return String::new();
    };
    static END: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^## |^\[[^\]]+\]: "));
    let rest = &text[m.end()..];
    let body = match END.find(rest) {
        Some(e) => &rest[..e.start()],
        None => rest,
    };
    py::strip(body).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::version::ctx;

    fn msgs(m: &[&str]) -> Vec<String> {
        m.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn message_sections() {
        let h = message_blocks(&msgs(&["Tab completion", "Fixed: the crash", "Changed: faster start"]), "Added");
        let want: Vec<(String, Vec<String>)> = vec![
            ("Added".into(), vec!["- Tab completion".into()]),
            ("Fixed".into(), vec!["- The crash".into()]),
            ("Changed".into(), vec!["- Faster start".into()]),
        ];
        assert_eq!(h.into_iter().collect::<Vec<_>>(), want);
        let h = message_blocks(&msgs(&["### Removed\n\n- Old flag"]), "Added");
        assert_eq!(h.into_iter().collect::<Vec<_>>(), vec![("Removed".to_string(), vec!["- Old flag".to_string()])]);
    }

    #[test]
    fn raw_changelog() {
        let text = "# C\n\n## Unreleased\n\n- note one\n\n## v1.0.0 (2026-01-01)\nold\n";
        let c = ctx(&[("version", "1.1.0"), ("date", "2026-11-11"), ("title", "Plugins"), ("build", "8"), ("tag", "v1.1.0")]);
        let cl: Table = r#"style = "raw"
intro = ["demo {version}: {title}.", "- Versions {version} (app {version}+{build})."]"#
            .parse()
            .unwrap();
        let res = rewrite_changelog(text, &cl, &c, &msgs(&["Plugins"]), "Added", false).unwrap();
        assert!(
            res.contains("## Unreleased\n\n## v1.1.0 (2026-11-11)\ndemo 1.1.0: Plugins.\n- Versions 1.1.0 (app 1.1.0+8).\n- note one\n\n## v1.0.0")
        );
        assert!(rewrite_changelog("## Unreleased\n\n## v1.0.0 (x)\n", &cl, &c, &[], "Added", false).is_err());
    }

    #[test]
    fn notes() {
        let text = "## [Unreleased]\n\n## [0.2.0-alpha.8] - 2026-11-15\n\n### Added\n\n- Mac.\n\n## [0.2.0-alpha.7] - 2026-11-15\n\n- Old.\n";
        assert_eq!(changelog_notes(text, "0.2.0-alpha.8"), "### Added\n\n- Mac.");
        assert_eq!(changelog_notes(text, "0.2.0-alpha.9"), "");
    }
}
