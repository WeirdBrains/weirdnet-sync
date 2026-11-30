//! HTTP(S) reads (the crates.io index, release files for sha256), plus `file://` URLs as
//! Python's urllib allowed.

use std::io::Read;
use std::time::Duration;

use sha2::{Digest, Sha256};

fn agent(timeout: u64) -> ureq::Agent {
    ureq::AgentBuilder::new().timeout(Duration::from_secs(timeout)).build()
}

fn file_path(url: &str) -> Option<String> {
    url.strip_prefix("file://").map(|p| p.to_string())
}

/// The body of `url`; `Ok(None)` for 404.
pub fn get_text(url: &str) -> Result<Option<String>, String> {
    if let Some(p) = file_path(url) {
        return match std::fs::read_to_string(&p) {
            Ok(t) => Ok(Some(t)),
            Err(e) => Err(format!("<urlopen error {e}>")),
        };
    }
    match agent(30).get(url).call() {
        Ok(r) => r.into_string().map(Some).map_err(|e| format!("<urlopen error {e}>")),
        Err(ureq::Error::Status(404, _)) => Ok(None),
        Err(ureq::Error::Status(code, r)) => Err(format!("HTTP Error {code}: {}", r.status_text())),
        Err(e) => Err(format!("<urlopen error {e}>")),
    }
}

/// sha256 (hex) of the file at `url`.
pub fn sha256_url(url: &str) -> Result<String, String> {
    let mut reader: Box<dyn Read> = if let Some(p) = file_path(url) {
        Box::new(std::fs::File::open(&p).map_err(|e| format!("<urlopen error {e}>"))?)
    } else {
        match agent(120).get(url).call() {
            Ok(r) => r.into_reader(),
            Err(ureq::Error::Status(code, r)) => return Err(format!("HTTP Error {code}: {}", r.status_text())),
            Err(e) => return Err(format!("<urlopen error {e}>")),
        }
    };
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_bytes(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}
