//! Disk-backed clipboard item model shared by clipboard, daemon, and history.
//!
//! Small representations (<= INLINE_THRESHOLD) live in RAM; larger ones live
//! on disk so the daemon stays well under 30 MiB RSS even for 20 MiB items.

use anyhow::Result;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Payloads larger than this spill to disk.
pub const INLINE_THRESHOLD: u64 = 64 * 1024;

#[derive(Clone, Debug)]
pub enum Payload {
    Mem(Arc<Vec<u8>>),
    File(PathBuf),
}

struct ArcBytes(Arc<Vec<u8>>);
impl AsRef<[u8]> for ArcBytes {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl Payload {
    pub fn open_reader(&self) -> Result<Box<dyn Read + Send>> {
        match self {
            Payload::Mem(v) => Ok(Box::new(Cursor::new(ArcBytes(v.clone())))),
            Payload::File(p) => Ok(Box::new(File::open(p)?)),
        }
    }

    pub fn read_prefix(&self, max: usize) -> Result<Vec<u8>> {
        match self {
            Payload::Mem(v) => Ok(v[..v.len().min(max)].to_vec()),
            Payload::File(p) => {
                let mut f = File::open(p)?;
                let mut buf = Vec::with_capacity(max.min(4096));
                (&mut f).take(max as u64).read_to_end(&mut buf)?;
                Ok(buf)
            }
        }
    }

    pub fn sha256_update(&self, h: &mut Sha256) -> Result<()> {
        match self {
            Payload::Mem(v) => h.update(v.as_slice()),
            Payload::File(p) => {
                let mut f = File::open(p)?;
                let mut buf = [0u8; 16 * 1024];
                loop {
                    let n = f.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    h.update(&buf[..n]);
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct Rep {
    pub mime: String,
    pub len: u64,
    /// Original file name when this representation carries a copied file.
    pub file_name: Option<String>,
    pub payload: Payload,
}

#[derive(Clone, Debug)]
pub struct Clip {
    pub reps: Vec<Rep>,
}

impl Clip {
    pub fn total_bytes(&self) -> u64 {
        self.reps.iter().map(|r| r.len).sum()
    }

    pub fn is_files(&self) -> bool {
        !self.reps.is_empty() && self.reps.iter().all(|r| r.file_name.is_some())
    }

    // A synced file can be renamed when saved. Compare its bytes independently.
    pub fn transfer_digest(&self) -> Result<String> {
        if let [rep] = self.reps.as_slice() {
            let mut hash = Sha256::new();
            rep.payload.sha256_update(&mut hash)?;
            return Ok(hex::encode(hash.finalize()));
        }
        Ok(hex::encode(self.content_sha256()?))
    }

    pub fn content_sha256(&self) -> Result<[u8; 32]> {
        let mut h = Sha256::new();
        for r in &self.reps {
            h.update(r.mime.as_bytes());
            h.update([0]);
            if let Some(name) = &r.file_name {
                h.update(name.as_bytes());
            }
            h.update([0]);
            h.update(r.len.to_le_bytes());
            r.payload.sha256_update(&mut h)?;
        }
        Ok(h.finalize().into())
    }

    /// Hash of metadata only (mime/name/len), skipping payload bytes. Used for
    /// targeted transfers so very large files need not be re-read for hashing.
    pub fn content_sha256_meta(&self) -> Result<[u8; 32]> {
        let mut h = Sha256::new();
        for r in &self.reps {
            h.update(r.mime.as_bytes());
            h.update([0]);
            if let Some(name) = &r.file_name {
                h.update(name.as_bytes());
            }
            h.update([0]);
            h.update(r.len.to_le_bytes());
        }
        Ok(h.finalize().into())
    }
}

static SPOOL_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn new_spool_path(spool_dir: &Path, tag: &str) -> Result<PathBuf> {
    std::fs::create_dir_all(spool_dir)?;
    let n = SPOOL_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    Ok(spool_dir.join(format!("{tag}-{pid}-{n}.tmp")))
}

/// Sanitize a remote file name so it can never escape the target directory.
pub fn sanitize_file_name(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| *c != '\0' && !c.is_control())
        .collect::<String>();
    let trimmed = base.trim().trim_start_matches('.');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "file".to_string()
    } else {
        trimmed.chars().take(200).collect()
    }
}

/// Encode a local path as a `file://...` URI (RFC 8089).
pub fn path_to_file_uri(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut out = String::from("file://");
    for &b in path.as_os_str().as_bytes() {
        let safe = b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~');
        if safe {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Parse a `file://` URI into a local Unix path.
pub fn file_uri_to_path(uri: &str) -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    let rest = uri.trim().strip_prefix("file://")?;
    let path_part = if let Some(p) = rest.strip_prefix("localhost/") {
        format!("/{p}")
    } else if rest.starts_with('/') {
        rest.to_string()
    } else {
        return None;
    };
    let bytes = path_part.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    Some(PathBuf::from(OsString::from_vec(out)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_blocks_traversal() {
        assert_eq!(sanitize_file_name("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_file_name("..\\..\\evil.exe"), "evil.exe");
        assert_eq!(sanitize_file_name(".."), "file");
        assert_eq!(sanitize_file_name(".hidden"), "hidden");
        assert_eq!(sanitize_file_name("报告 2026.pdf"), "报告 2026.pdf");
    }

    #[test]
    fn file_uri_roundtrip() {
        let p = PathBuf::from("/tmp/hello world/中文 file#1.png");
        let u = path_to_file_uri(&p);
        assert!(u.starts_with("file:///tmp/hello%20world/"));
        assert_eq!(file_uri_to_path(&u).unwrap(), p);
    }
}
