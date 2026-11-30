//! The shared WeirdBrains release tool, ported from `release.py` (kept in `python-reference/`
//! as the parity reference). See the README for the subcommands and `release.toml`.

pub mod changelog;
pub mod cli;
pub mod config;
pub mod crates;
pub mod cut;
pub mod difflib;
pub mod error;
pub mod files;
pub mod github;
pub mod http;
pub mod interrupt;
pub mod platforms;
pub mod proc;
pub mod py;
pub mod pyre;
pub mod tarball;
pub mod taur;
pub mod updates;
pub mod vendor;
pub mod version;

/// `print(..., flush=True)`: stdout is line-buffered, so each line is out before a child runs.
#[macro_export]
macro_rules! out {
    () => { println!() };
    ($($a:tt)*) => { println!($($a)*) };
}

/// The program name in hints (`release.py` in the Python reference).
pub const PROG: &str = "weirdnet-release";
