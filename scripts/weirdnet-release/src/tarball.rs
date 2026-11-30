//! Tar archives written byte for byte the way Python's `tarfile` (PAX format) writes them, and
//! gzip with a zero mtime, so release archives are reproducible.

use std::io::Write;

use flate2::Compression;
use flate2::write::GzEncoder;

const BLOCK: usize = 512;
const RECORD: usize = 20 * BLOCK;

pub enum Kind {
    File,
    Dir,
    Symlink(String),
}

pub struct Entry {
    pub name: String,
    pub kind: Kind,
    pub mode: u32,
    pub data: Vec<u8>,
}

fn stn(s: &[u8], len: usize) -> Vec<u8> {
    let mut v = s[..s.len().min(len)].to_vec();
    v.resize(len, 0);
    v
}

fn itn(n: u64, digits: usize) -> Vec<u8> {
    let mut v = format!("{:0width$o}", n, width = digits - 1).into_bytes();
    v.push(0);
    v
}

fn header(name: &str, typeflag: u8, mode: u32, size: u64, linkname: &str) -> Vec<u8> {
    let mut b = Vec::with_capacity(BLOCK);
    b.extend(stn(name.as_bytes(), 100));
    b.extend(itn((mode & 0o7777) as u64, 8));
    b.extend(itn(0, 8));
    b.extend(itn(0, 8));
    b.extend(itn(size, 12));
    b.extend(itn(0, 12));
    b.extend(b"        ");
    b.push(typeflag);
    b.extend(stn(linkname.as_bytes(), 100));
    b.extend(b"ustar\x0000");
    b.extend(stn(b"", 32));
    b.extend(stn(b"", 32));
    b.extend(stn(b"", 8));
    b.extend(stn(b"", 8));
    b.extend(stn(b"", 155));
    b.resize(BLOCK, 0);
    let sum: u32 = b.iter().map(|&x| x as u32).sum();
    let ck = format!("{sum:06o}\0");
    b[148..155].copy_from_slice(ck.as_bytes());
    b
}

fn pax(records: &[(&str, &str)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (k, v) in records {
        let l = k.len() + v.len() + 3;
        let mut p = 0usize;
        loop {
            let n = l + p.to_string().len();
            if n == p {
                break;
            }
            p = n;
        }
        body.extend(format!("{p} {k}={v}\n").into_bytes());
    }
    let mut out = header("././@PaxHeader", b'x', 0, body.len() as u64, "");
    let pad = (BLOCK - body.len() % BLOCK) % BLOCK;
    out.extend(body);
    out.extend(std::iter::repeat_n(0u8, pad));
    out
}

/// The uncompressed archive.
pub fn tar(entries: &[Entry]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in entries {
        let mut name = e.name.clone();
        if matches!(e.kind, Kind::Dir) && !name.ends_with('/') {
            name.push('/');
        }
        let (flag, size, link) = match &e.kind {
            Kind::File => (b'0', e.data.len() as u64, String::new()),
            Kind::Dir => (b'5', 0, String::new()),
            Kind::Symlink(t) => (b'2', 0, t.clone()),
        };
        let mut recs: Vec<(&str, &str)> = vec![];
        if !name.is_ascii() || name.len() > 100 {
            recs.push(("path", &name));
        }
        if !link.is_ascii() || link.len() > 100 {
            recs.push(("linkpath", &link));
        }
        if !recs.is_empty() {
            out.extend(pax(&recs));
        }
        out.extend(header(&name, flag, e.mode, size, &link));
        if let Kind::File = e.kind {
            out.extend(&e.data);
            let pad = (BLOCK - e.data.len() % BLOCK) % BLOCK;
            out.extend(std::iter::repeat_n(0u8, pad));
        }
    }
    out.extend(std::iter::repeat_n(0u8, 2 * BLOCK));
    let rem = out.len() % RECORD;
    if rem > 0 {
        out.extend(std::iter::repeat_n(0u8, RECORD - rem));
    }
    out
}

/// gzip, level 9, mtime 0, no file name.
pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::best());
    enc.write_all(data).expect("in-memory gzip");
    enc.finish().expect("in-memory gzip")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_checksum_and_padding() {
        let t = tar(&[
            Entry { name: "x".into(), kind: Kind::Dir, mode: 0o755, data: vec![] },
            Entry { name: "x/a".into(), kind: Kind::File, mode: 0o644, data: b"hi".to_vec() },
        ]);
        assert_eq!(t.len(), RECORD);
        assert_eq!(&t[0..2], b"x/");
        assert_eq!(&t[257..265], b"ustar\x0000");
        let mut ar = ::tar::Archive::new(&t[..]);
        let names: Vec<String> = ar.entries().unwrap().map(|e| e.unwrap().path().unwrap().display().to_string()).collect();
        assert_eq!(names, vec!["x/", "x/a"]);
    }
}
