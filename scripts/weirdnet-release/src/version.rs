//! Versions: parsing, ordering, bumps, package spellings and `{placeholder}` filling.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;

use crate::bail;
use crate::error::Result;
use crate::py;

pub const PRE_STAGES: [&str; 3] = ["alpha", "beta", "rc"];
pub const ORDER: [&str; 6] = ["Added", "Changed", "Deprecated", "Removed", "Fixed", "Security"];

static SEMVER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-(alpha|beta|rc)\.([1-9]\d*))?$").unwrap());
static PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\{(version|old|tag|old_tag|date|title|title_cell|build|project|work|pkgver|debver|prerelease|gh_prerelease)\}").unwrap()
});

/// A sortable key: (MAJOR, MINOR, PATCH, stage, N), where a release sorts after its
/// pre-releases (alpha < beta < rc < release).
pub type Key = (u64, u64, u64, usize, u64);

pub fn parse_version(v: &str) -> Result<Key> {
    let bad =
        || crate::err!("version {} is not MAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH-(alpha|beta|rc).N (no v prefix or build metadata)", py::repr(v));
    let c = SEMVER.captures(py::strip(v)).ok_or_else(bad)?;
    let num = |i: usize| -> Result<u64> {
        match c.get(i) {
            Some(m) => m.as_str().parse().map_err(|_| bad()),
            None => Ok(0),
        }
    };
    let rank = match c.get(4) {
        Some(m) => PRE_STAGES.iter().position(|s| *s == m.as_str()).unwrap(),
        None => PRE_STAGES.len(),
    };
    Ok((num(1)?, num(2)?, num(3)?, rank, num(5)?))
}

pub fn is_prerelease(v: &str) -> Result<bool> {
    Ok(parse_version(v)?.3 < PRE_STAGES.len())
}

/// The next version. A plain bump from a pre-release finishes it the way semver tools do
/// (1.2.0-rc.1 --minor is 1.2.0, 1.2.3-rc.1 --minor is 1.3.0). With pre (alpha|beta|rc):
/// without a part it continues the current pre-release (alpha.7 -> alpha.8, alpha -> beta.1)
/// or starts one on the next minor; with a part it starts one on that bump of X.Y.Z.
pub fn bump(version: &str, part: Option<&str>, pre: Option<&str>) -> Result<String> {
    let (ma, mi, pa, rank, n) = parse_version(version)?;
    let cur_pre = rank < PRE_STAGES.len();
    if let Some(p) = pre {
        if !PRE_STAGES.contains(&p) {
            bail!("unknown pre-release stage {} (alpha, beta or rc)", py::repr(p));
        }
    }
    if let (Some(p), None, true) = (pre, part, cur_pre) {
        let want = PRE_STAGES.iter().position(|s| *s == p).unwrap();
        if want < rank {
            bail!("{version} is past {p}; use --pre {} or a later stage", PRE_STAGES[rank]);
        }
        return Ok(format!("{ma}.{mi}.{pa}-{p}.{}", if want == rank { n + 1 } else { 1 }));
    }
    let base = match part.unwrap_or("minor") {
        "major" => {
            if cur_pre && pre.is_none() && mi == 0 && pa == 0 {
                format!("{ma}.0.0")
            } else {
                format!("{}.0.0", ma + 1)
            }
        }
        "minor" => {
            if cur_pre && pre.is_none() && pa == 0 {
                format!("{ma}.{mi}.0")
            } else {
                format!("{ma}.{}.0", mi + 1)
            }
        }
        "patch" => {
            if cur_pre && pre.is_none() {
                format!("{ma}.{mi}.{pa}")
            } else {
                format!("{ma}.{mi}.{}", pa + 1)
            }
        }
        other => bail!("unknown bump {}", py::repr(other)),
    };
    Ok(match pre {
        Some(p) => format!("{base}-{p}.1"),
        None => base,
    })
}

/// Arch pkgver for a version: 0.2.0-alpha.8 -> 0.2.0alpha8.
pub fn pkgver(version: &str) -> Result<String> {
    let (ma, mi, pa, rank, n) = parse_version(version)?;
    let pre = if rank < PRE_STAGES.len() { format!("{}{n}", PRE_STAGES[rank]) } else { String::new() };
    Ok(format!("{ma}.{mi}.{pa}{pre}"))
}

/// Debian/RPM upstream version: 0.2.0-alpha.8 -> 0.2.0~alpha.8.
pub fn debver(version: &str) -> Result<String> {
    let (ma, mi, pa, rank, n) = parse_version(version)?;
    let pre = if rank < PRE_STAGES.len() { format!("~{}.{n}", PRE_STAGES[rank]) } else { String::new() };
    Ok(format!("{ma}.{mi}.{pa}{pre}"))
}

/// Placeholder values for `fill`.
pub type Ctx = HashMap<String, String>;

/// Placeholders derived from a version: {pkgver}, {debver}, {prerelease}, {gh_prerelease}.
pub fn version_ctx(version: &str, ctx: &mut Ctx) -> Result<()> {
    let pre = is_prerelease(version)?;
    ctx.insert("pkgver".into(), pkgver(version)?);
    ctx.insert("debver".into(), debver(version)?);
    ctx.insert("prerelease".into(), if pre { "true" } else { "false" }.into());
    ctx.insert("gh_prerelease".into(), if pre { "--prerelease" } else { "" }.into());
    Ok(())
}

/// Build a context from pairs.
pub fn ctx(pairs: &[(&str, &str)]) -> Ctx {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

/// Today's date (YYYY-MM-DD) in a time zone.
pub fn today(tz: &str) -> Result<String> {
    let now = jiff::Timestamp::now().in_tz(tz).map_err(|e| crate::err!("timezone {}: {e}", py::repr(tz)))?;
    Ok(now.date().to_string())
}

/// Replace {version}, {old}, {tag}, {date}, {title}, ... and nothing else, so regex
/// quantifiers like \d{4} survive. With `regex` the values are escaped for a pattern.
pub fn fill(template: &str, ctx: &Ctx, regex: bool) -> String {
    PLACEHOLDER
        .replace_all(template, |c: &regex::Captures| match ctx.get(&c[1]) {
            Some(v) if regex => regex::escape(v),
            Some(v) => v.clone(),
            None => c[0].to_string(),
        })
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bumps() {
        assert_eq!(bump("1.4.5", Some("minor"), None).unwrap(), "1.5.0");
        assert_eq!(bump("1.4.5", Some("patch"), None).unwrap(), "1.4.6");
        assert_eq!(bump("1.4.5", Some("major"), None).unwrap(), "2.0.0");
        for bad in ["1.2", "01.2.0", "v1.2.3", "1.2.3-rc.0", "1.2.3-pre.1", "1.2.3-alpha", "1.2.3+b"] {
            assert!(parse_version(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn fill_keeps_regex_quantifiers() {
        assert_eq!(fill(r"\d{4} {version}", &ctx(&[("version", "1.2.3")]), false), r"\d{4} 1.2.3");
        assert_eq!(fill("v{old}", &ctx(&[("old", "1.2.3")]), true), r"v1\.2\.3");
    }

    #[test]
    fn pre_release_order_and_bumps() {
        let order = ["0.1.9", "0.2.0-alpha.1", "0.2.0-alpha.2", "0.2.0-alpha.10", "0.2.0-beta.1", "0.2.0-rc.1", "0.2.0", "0.2.1"];
        let mut sorted = order.to_vec();
        sorted.sort_by_key(|v| parse_version(v).unwrap());
        assert_eq!(sorted, order);
        assert!(is_prerelease("0.2.0-rc.3").unwrap());
        assert!(!is_prerelease("0.2.0").unwrap());
        let b = |v, part, pre| bump(v, part, pre).unwrap();
        assert_eq!(b("0.2.0-alpha.7", None, Some("alpha")), "0.2.0-alpha.8");
        assert_eq!(b("0.2.0-alpha.7", None, Some("beta")), "0.2.0-beta.1");
        assert_eq!(b("0.2.0-rc.2", None, Some("rc")), "0.2.0-rc.3");
        assert!(bump("0.2.0-beta.1", None, Some("alpha")).is_err());
        assert_eq!(b("0.1.4", None, Some("alpha")), "0.2.0-alpha.1");
        assert_eq!(b("0.1.4", Some("patch"), Some("rc")), "0.1.5-rc.1");
        assert_eq!(b("0.1.4", Some("major"), Some("alpha")), "1.0.0-alpha.1");
        assert_eq!(b("0.2.0-alpha.7", Some("minor"), None), "0.2.0");
        assert_eq!(b("0.2.0-alpha.7", Some("patch"), None), "0.2.0");
        assert_eq!(b("0.2.3-alpha.7", Some("minor"), None), "0.3.0");
        assert_eq!(b("1.0.0-rc.1", Some("major"), None), "1.0.0");
        assert_eq!(b("1.2.0-rc.1", Some("major"), None), "2.0.0");
    }

    #[test]
    fn package_versions() {
        assert_eq!(pkgver("0.2.0-alpha.8").unwrap(), "0.2.0alpha8");
        assert_eq!(pkgver("0.2.0").unwrap(), "0.2.0");
        assert_eq!(debver("0.2.0-alpha.8").unwrap(), "0.2.0~alpha.8");
        assert_eq!(debver("1.4.0").unwrap(), "1.4.0");
        let mut c = Ctx::new();
        version_ctx("0.2.0-rc.1", &mut c).unwrap();
        assert_eq!((c["prerelease"].as_str(), c["gh_prerelease"].as_str()), ("true", "--prerelease"));
        let mut c = ctx(&[("version", "x")]);
        version_ctx("0.2.0-alpha.8", &mut c).unwrap();
        assert_eq!(fill("pkgver={pkgver} deb={debver} {gh_prerelease}", &c, false), "pkgver=0.2.0alpha8 deb=0.2.0~alpha.8 --prerelease");
    }
}
