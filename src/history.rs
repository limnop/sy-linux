//! Local SQLite history + blob/file persistence and retention pruning.
//!
//! Layout under `~/.local/share/sy/`:
//!   history.db                         SQLite (WAL mode)
//!   blobs/<YYYYMMDD-HHMMSS>-<src>.<ext> Non-file binary/large representations (images, large text)
//!   files/<original name>               Copied files keep their original name; a name
//!                                       clash with different content gets a `-2`, `-3`…
//!                                       suffix, identical content reuses the stored file.

use crate::clip::{Clip, INLINE_THRESHOLD, Payload, Rep, sanitize_file_name};
use crate::config;
use anyhow::{Context, Result};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Up,
    Down,
}

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self {
            Direction::Up => "up",
            Direction::Down => "down",
        }
    }
    pub fn from_str(s: &str) -> Self {
        match s {
            "up" => Direction::Up,
            _ => Direction::Down,
        }
    }
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct HistoryItem {
    pub id: String,
    pub created_ms: u64,
    pub direction: Direction,
    pub from_device: String,
    pub kind: String,
    pub primary_mime: String,
    pub preview: String,
    pub total_bytes: u64,
    pub sha256: String,
    pub local_path: Option<PathBuf>,
}

pub struct History {
    conn: Connection,
    blobs_dir: PathBuf,
    files_dir: PathBuf,
    received_dir: PathBuf,
}

impl History {
    pub fn open_default() -> Result<Self> {
        Self::open(&config::history_db_path(), &config::blobs_dir(), &config::files_dir())
    }

    pub fn open(db_path: &Path, blobs_dir: &Path, files_dir: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::create_dir_all(blobs_dir)?;
        std::fs::create_dir_all(files_dir)?;
        let received_dir = files_dir.parent().map(|p| p.join("received")).unwrap_or_else(|| files_dir.join("received"));
        std::fs::create_dir_all(&received_dir)?;
        let conn = Connection::open(db_path).with_context(|| format!("open {}", db_path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "cache_size", -512)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS items (
                id           TEXT PRIMARY KEY,
                created_ms   INTEGER NOT NULL,
                direction    TEXT NOT NULL,
                from_device  TEXT NOT NULL,
                kind         TEXT NOT NULL,
                primary_mime TEXT NOT NULL,
                preview      TEXT NOT NULL,
                total_bytes  INTEGER NOT NULL,
                sha256       TEXT NOT NULL,
                local_path   TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_items_created ON items(created_ms DESC);
            CREATE TABLE IF NOT EXISTS item_reps (
                item_id     TEXT NOT NULL REFERENCES items(id) ON DELETE CASCADE,
                idx         INTEGER NOT NULL,
                mime        TEXT NOT NULL,
                len         INTEGER NOT NULL,
                file_name   TEXT,
                blob_path   TEXT,
                inline_data BLOB,
                PRIMARY KEY (item_id, idx)
            );",
        )?;
        Ok(Self { conn, blobs_dir: blobs_dir.to_path_buf(), files_dir: files_dir.to_path_buf(), received_dir })
    }

    pub fn reuse(&self, digest: &str, size: u64, mime: &str, file: bool, time: u64) -> Result<Option<(HistoryItem, Clip)>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, created_ms, direction, from_device, kind, primary_mime, preview, total_bytes, sha256, local_path
             FROM items
             WHERE total_bytes = ?1 AND (primary_mime = ?2 OR (?3 AND kind = 'file') OR sha256 = ?4)
             ORDER BY created_ms DESC",
        )?;
        let rows = stmt.query_map(params![size as i64, mime, file, digest], |r| {
            let lp: Option<String> = r.get(9)?;
            Ok(HistoryItem {
                id: r.get(0)?,
                created_ms: r.get::<_, i64>(1)? as u64,
                direction: Direction::from_str(&r.get::<_, String>(2)?),
                from_device: r.get(3)?,
                kind: r.get(4)?,
                primary_mime: r.get(5)?,
                preview: r.get(6)?,
                total_bytes: r.get::<_, i64>(7)? as u64,
                sha256: r.get(8)?,
                local_path: lp.map(PathBuf::from),
            })
        })?;
        let mut candidates = Vec::new();
        for r in rows {
            candidates.push(r?);
        }
        drop(stmt);
        for mut item in candidates {
            let Some(clip) = self.load_clip(&item.id)? else { continue };
            if clip.reps[0].file_name.is_some() != file ||
                clip.transfer_digest().ok().as_deref() != Some(digest) { continue; }
            item.created_ms = self.conn.query_row(
                "UPDATE items SET created_ms=max(?1,(SELECT max(created_ms)+1 FROM items)) WHERE id=?2 RETURNING created_ms",
                params![time, item.id], |r| r.get(0))?;
            return Ok(Some((item, clip)));
        }
        Ok(None)
    }

    /// Persist a clip into history. Moves/copies any disk-backed or image/file
    /// representations into permanent `blobs/` or `files/` storage, updating
    /// `clip.reps[i].payload` so callers can keep serving from the permanent path.
    pub fn record(
        &mut self,
        id: [u8; 16],
        created_ms: u64,
        dir: Direction,
        from_device: [u8; 16],
        source: &str,
        clip: &mut Clip,
    ) -> Result<HistoryItem> {
        if let Some(rep) = clip.reps.first() {
            if let Some((item, saved)) = self.reuse(&clip.transfer_digest()?, clip.total_bytes(),
                &rep.mime, rep.file_name.is_some(), created_ms)? {
                for r in &clip.reps {
                    if let Payload::File(p) = &r.payload {
                        if p.starts_with(config::spool_dir()) { let _ = std::fs::remove_file(p); }
                    }
                }
                *clip = saved;
                return Ok(item);
            }
        }
        let id_hex = hex::encode(id);
        let dev_hex = hex::encode(from_device);
        let source_label = if !source.trim().is_empty() {
            source.trim().to_string()
        } else {
            dev_hex[..8].to_string()
        };
        let sha_hex = hex::encode(clip.content_sha256()?);
        let total_bytes = clip.total_bytes();
        let (kind, primary_mime, preview) = summarize(clip)?;

        let mut primary_local_path: Option<PathBuf> = None;
        let mut stored_paths: Vec<Option<PathBuf>> = Vec::with_capacity(clip.reps.len());

        for rep in clip.reps.iter_mut() {
            let must_persist_file = rep.file_name.is_some()
                || rep.mime.starts_with("image/")
                || rep.len > INLINE_THRESHOLD
                || matches!(rep.payload, Payload::File(_));

            if must_persist_file {
                let dest = if let Some(name) = rep.file_name.as_deref() {
                    unique_named_file_path(&self.files_dir, name, &rep.payload, rep.len)?
                } else {
                    unique_synced_path(&self.blobs_dir, created_ms, &source_label, mime_ext(&rep.mime))
                };
                persist_payload(&rep.payload, &dest)?;
                rep.payload = Payload::File(dest.clone());
                if primary_local_path.is_none()
                    && (rep.file_name.is_some() || rep.mime.starts_with("image/") || rep.len > INLINE_THRESHOLD)
                {
                    primary_local_path = Some(dest.clone());
                }
                stored_paths.push(Some(dest));
            } else {
                stored_paths.push(None);
            }
        }

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO items
                (id, created_ms, direction, from_device, kind, primary_mime, preview, total_bytes, sha256, local_path)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                &id_hex,
                created_ms as i64,
                dir.as_str(),
                &source_label,
                &kind,
                &primary_mime,
                &preview,
                total_bytes as i64,
                &sha_hex,
                primary_local_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
            ],
        )?;
        for (idx, rep) in clip.reps.iter().enumerate() {
            let blob_path = stored_paths[idx].as_ref().map(|p| p.to_string_lossy().into_owned());
            let inline: Option<&[u8]> = match (&stored_paths[idx], &rep.payload) {
                (None, Payload::Mem(v)) => Some(v.as_slice()),
                _ => None,
            };
            tx.execute(
                "INSERT OR REPLACE INTO item_reps (item_id, idx, mime, len, file_name, blob_path, inline_data)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![&id_hex, idx as i64, &rep.mime, rep.len as i64, &rep.file_name, &blob_path, inline],
            )?;
        }
        tx.commit()?;

        Ok(HistoryItem {
            id: id_hex,
            created_ms,
            direction: dir,
            from_device: source_label,
            kind,
            primary_mime,
            preview,
            total_bytes,
            sha256: sha_hex,
            local_path: primary_local_path,
        })
    }

    /// Record a targeted (direct) transfer in history. `Down`: persist file reps
    /// into `received/` (original names, `-2`/`-3` conflicts). `Up`: keep the
    /// sender's original paths (no copy). Uses a metadata-only hash so very large
    /// files are not re-read just to hash them.
    pub fn record_direct(
        &mut self,
        id: [u8; 16],
        created_ms: u64,
        dir: Direction,
        from_device: [u8; 16],
        source: &str,
        peer_name: &str,
        clip: &mut Clip,
    ) -> Result<HistoryItem> {
        let id_hex = hex::encode(id);
        let source_label = if !source.trim().is_empty() {
            source.trim().to_string()
        } else {
            hex::encode(from_device)[..8].to_string()
        };
        let sha_hex = hex::encode(clip.content_sha256_meta()?);
        let total_bytes = clip.total_bytes();
        let (kind, primary_mime, _) = summarize(clip)?;
        let names: Vec<&str> = clip.reps.iter().filter_map(|r| r.file_name.as_deref()).collect();
        let base_preview = if names.len() == 1 {
            names[0].to_string()
        } else {
            format!("{} (+{} 个文件)", names.first().copied().unwrap_or("file"), names.len() - 1)
        };
        let preview = match dir {
            Direction::Up => format!("→ {peer_name}: {base_preview}"),
            Direction::Down => format!("← {peer_name}: {base_preview}"),
        };
        let mut primary_local_path: Option<PathBuf> = None;
        let mut stored_paths: Vec<Option<PathBuf>> = Vec::with_capacity(clip.reps.len());
        for rep in clip.reps.iter_mut() {
            if rep.file_name.is_some() {
                let name = rep.file_name.as_deref().unwrap();
                let dest = match (dir, &rep.payload) {
                    (Direction::Up, Payload::File(p)) => p.clone(),
                    _ => {
                        let d = unique_named_file_path(&self.received_dir, name, &rep.payload, rep.len)?;
                        persist_payload(&rep.payload, &d)?;
                        rep.payload = Payload::File(d.clone());
                        d
                    }
                };
                if primary_local_path.is_none() {
                    primary_local_path = Some(dest.clone());
                }
                stored_paths.push(Some(dest));
            } else {
                stored_paths.push(None);
            }
        }
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO items
                (id, created_ms, direction, from_device, kind, primary_mime, preview, total_bytes, sha256, local_path)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                &id_hex, created_ms as i64, dir.as_str(), &source_label, &kind, &primary_mime, &preview,
                total_bytes as i64, &sha_hex,
                primary_local_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
            ],
        )?;
        for (idx, rep) in clip.reps.iter().enumerate() {
            let blob_path = stored_paths[idx].as_ref().map(|p| p.to_string_lossy().into_owned());
            let inline: Option<&[u8]> = match (&stored_paths[idx], &rep.payload) {
                (None, Payload::Mem(v)) => Some(v.as_slice()),
                _ => None,
            };
            tx.execute(
                "INSERT OR REPLACE INTO item_reps (item_id, idx, mime, len, file_name, blob_path, inline_data)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![&id_hex, idx as i64, &rep.mime, rep.len as i64, &rep.file_name, &blob_path, inline],
            )?;
        }
        tx.commit()?;
        Ok(HistoryItem {
            id: id_hex, created_ms, direction: dir, from_device: source_label, kind, primary_mime,
            preview, total_bytes, sha256: sha_hex, local_path: primary_local_path,
        })
    }

    pub fn list(&self, limit: usize) -> Result<Vec<HistoryItem>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, created_ms, direction, from_device, kind, primary_mime, preview, total_bytes, sha256, local_path
             FROM items ORDER BY created_ms DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit as i64], |r| {
            let lp: Option<String> = r.get(9)?;
            Ok(HistoryItem {
                id: r.get(0)?,
                created_ms: r.get::<_, i64>(1)? as u64,
                direction: Direction::from_str(&r.get::<_, String>(2)?),
                from_device: r.get(3)?,
                kind: r.get(4)?,
                primary_mime: r.get(5)?,
                preview: r.get(6)?,
                total_bytes: r.get::<_, i64>(7)? as u64,
                sha256: r.get(8)?,
                local_path: lp.map(PathBuf::from),
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Reconstruct a Clip from history (for re-copying from TUI).
    pub fn load_clip(&self, id: &str) -> Result<Option<Clip>> {
        let mut stmt = self.conn.prepare(
            "SELECT mime, len, file_name, blob_path, inline_data
             FROM item_reps WHERE item_id = ?1 ORDER BY idx ASC",
        )?;
        let rows = stmt.query_map([id], |r| {
            let mime: String = r.get(0)?;
            let len: i64 = r.get(1)?;
            let file_name: Option<String> = r.get(2)?;
            let blob_path: Option<String> = r.get(3)?;
            let inline_data: Option<Vec<u8>> = r.get(4)?;
            Ok((mime, len as u64, file_name, blob_path, inline_data))
        })?;
        let mut reps = Vec::new();
        for row in rows {
            let (mime, len, file_name, blob_path, inline_data) = row?;
            let payload = if let Some(p) = blob_path {
                Payload::File(PathBuf::from(p))
            } else {
                Payload::Mem(Arc::new(inline_data.unwrap_or_default()))
            };
            reps.push(Rep { mime, len, file_name, payload });
        }
        if reps.is_empty() { Ok(None) } else { Ok(Some(Clip { reps })) }
    }

    /// Delete a single history item and unlink its blob/file payloads.
    pub fn delete(&mut self, id: &str) -> Result<bool> {
        let mut paths: Vec<PathBuf> = Vec::new();
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare("SELECT blob_path FROM item_reps WHERE item_id = ?1 AND blob_path IS NOT NULL")?;
            for p in stmt.query_map([id], |r| r.get::<_, String>(0))? {
                paths.push(PathBuf::from(p?));
            }
        }
        let n = tx.execute("DELETE FROM items WHERE id = ?1", [id])?;
        tx.commit()?;
        for p in paths {
            if path_still_referenced(&self.conn, &p) {
                continue;
            }
            let _ = std::fs::remove_file(&p);
            if let Some(parent) = p.parent() {
                if parent.starts_with(&self.files_dir) && parent != self.files_dir {
                    let _ = std::fs::remove_dir(parent);
                }
            }
        }
        Ok(n > 0)
    }

    /// Prune expired/excess items according to retention policy and unlink
    /// their blob/file paths. Never removes `keep_id` if provided.
    pub fn prune(&mut self, max_items: u64, max_age_secs: u64, max_bytes: u64, keep_id: Option<&str>) -> Result<usize> {
        let now_ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
        let mut to_delete: Vec<String> = Vec::new();

        // 1. Age limit
        if max_age_secs > 0 {
            let cutoff = now_ms.saturating_sub(max_age_secs.saturating_mul(1000)) as i64;
            let mut stmt = self.conn.prepare("SELECT id FROM items WHERE created_ms < ?1")?;
            for id in stmt.query_map([cutoff], |r| r.get::<_, String>(0))? {
                let id = id?;
                if keep_id != Some(id.as_str()) {
                    to_delete.push(id);
                }
            }
        }

        // 2. Count & total bytes limits over remaining items (newest first)
        {
            let mut stmt = self.conn.prepare("SELECT id, total_bytes FROM items ORDER BY created_ms DESC")?;
            let rows: Vec<(String, u64)> = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64)))?
                .collect::<rusqlite::Result<_>>()?;
            let mut kept_count = 0u64;
            let mut kept_bytes = 0u64;
            for (id, bytes) in rows {
                if to_delete.contains(&id) {
                    continue;
                }
                if keep_id == Some(id.as_str()) {
                    kept_count += 1;
                    kept_bytes = kept_bytes.saturating_add(bytes);
                    continue;
                }
                let over_count = max_items > 0 && kept_count >= max_items;
                let over_bytes = max_bytes > 0 && kept_count > 0 && kept_bytes.saturating_add(bytes) > max_bytes;
                if over_count || over_bytes {
                    to_delete.push(id);
                } else {
                    kept_count += 1;
                    kept_bytes = kept_bytes.saturating_add(bytes);
                }
            }
        }

        if to_delete.is_empty() {
            return Ok(0);
        }

        let mut paths_to_unlink: Vec<PathBuf> = Vec::new();
        let tx = self.conn.transaction()?;
        for id in &to_delete {
            let mut stmt = tx.prepare("SELECT blob_path FROM item_reps WHERE item_id = ?1 AND blob_path IS NOT NULL")?;
            for p in stmt.query_map([id], |r| r.get::<_, String>(0))? {
                paths_to_unlink.push(PathBuf::from(p?));
            }
            drop(stmt);
            tx.execute("DELETE FROM items WHERE id = ?1", [id])?;
        }
        tx.commit()?;

        for p in paths_to_unlink {
            if path_still_referenced(&self.conn, &p) {
                continue;
            }
            let _ = std::fs::remove_file(&p);
            if let Some(parent) = p.parent() {
                if parent.starts_with(&self.files_dir) && parent != self.files_dir {
                    let _ = std::fs::remove_dir(parent);
                }
            }
        }
        Ok(to_delete.len())
    }
}

fn persist_payload(payload: &Payload, dest: &Path) -> Result<()> {
    match payload {
        Payload::Mem(v) => {
            std::fs::write(dest, v.as_slice())?;
        }
        Payload::File(src) => {
            if src == dest {
                return Ok(());
            }
            // Only move if it's in our spool dir; never move user's original files!
            let in_spool = src.starts_with(config::spool_dir()) || src.file_name().is_some_and(|n| n.to_string_lossy().ends_with(".tmp"));
            if in_spool && std::fs::rename(src, dest).is_ok() {
                return Ok(());
            }
            std::fs::copy(src, dest)?;
            if in_spool {
                let _ = std::fs::remove_file(src);
            }
        }
    }
    Ok(())
}

fn fmt_timestamp_compact(ms: u64) -> String {
    let secs = (ms / 1000) as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&secs, &mut tm) };
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

fn sanitize_source_label(raw: &str) -> String {
    let s: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = s.trim_matches(['_', '-']);
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.chars().take(32).collect()
    }
}

/// Pick a destination for a copied file that keeps its original (sanitized)
/// name. If the name is taken by identical content, reuse that file; if the
/// content differs, try `<stem>-2.<ext>`, `<stem>-3.<ext>`, …
fn unique_named_file_path(dir: &Path, raw_name: &str, payload: &Payload, len: u64) -> Result<PathBuf> {
    let name = sanitize_file_name(raw_name);
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, format!(".{e}")),
        _ => (name.as_str(), String::new()),
    };
    let mut incoming: Option<[u8; 32]> = None;
    for n in 1..=10_000u32 {
        let cand = dir.join(if n == 1 { name.clone() } else { format!("{stem}-{n}{ext}") });
        let Ok(meta) = std::fs::metadata(&cand) else { return Ok(cand) };
        if !meta.is_file() || meta.len() != len {
            continue;
        }
        let digest = match incoming {
            Some(d) => d,
            None => {
                let mut h = Sha256::new();
                payload.sha256_update(&mut h)?;
                let d: [u8; 32] = h.finalize().into();
                incoming = Some(d);
                d
            }
        };
        let mut h = Sha256::new();
        if Payload::File(cand.clone()).sha256_update(&mut h).is_ok()
            && <[u8; 32]>::from(h.finalize()) == digest
        {
            return Ok(cand);
        }
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    Ok(dir.join(format!("{stem}-{now}{ext}")))
}

/// Whether any remaining history row still points at this stored path.
fn path_still_referenced(conn: &Connection, path: &Path) -> bool {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM item_reps WHERE blob_path = ?1)",
        params![path.to_string_lossy().as_ref()],
        |r| r.get::<_, i64>(0),
    )
    .map(|v| v != 0)
    .unwrap_or(true)
}

fn unique_synced_path(dir: &Path, created_ms: u64, source: &str, ext: &str) -> PathBuf {
    let ts = fmt_timestamp_compact(created_ms);
    let src = sanitize_source_label(source);
    let base = format!("{ts}-{src}");
    let first = dir.join(format!("{base}.{ext}"));
    if !first.exists() {
        return first;
    }
    for n in 2..=10_000 {
        let cand = dir.join(format!("{base}-{n}.{ext}"));
        if !cand.exists() {
            return cand;
        }
    }
    dir.join(format!("{base}-{}.{}", created_ms % 1000, ext))
}

fn mime_ext(mime: &str) -> &'static str {
    match mime.split(';').next().unwrap_or("").trim() {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/webp" => "webp",
        "image/gif" => "gif",
        "image/svg+xml" => "svg",
        "image/bmp" => "bmp",
        "text/html" => "html",
        "text/plain" => "txt",
        "application/pdf" => "pdf",
        _ => "bin",
    }
}

fn summarize(clip: &Clip) -> Result<(String, String, String)> {
    if clip.is_files() {
        let names: Vec<&str> = clip.reps.iter().filter_map(|r| r.file_name.as_deref()).collect();
        let preview = if names.len() == 1 {
            names[0].to_string()
        } else {
            format!("{} (+{} files)", names[0], names.len() - 1)
        };
        return Ok(("file".into(), "text/uri-list".into(), preview));
    }
    if let Some(img) = clip.reps.iter().find(|r| r.mime.starts_with("image/")) {
        return Ok(("image".into(), img.mime.clone(), format!("[{} {} B]", img.mime, img.len)));
    }
    if let Some(txt) = clip.reps.iter().find(|r| r.mime.starts_with("text/plain")) {
        let raw = txt.payload.read_prefix(256)?;
        let s = String::from_utf8_lossy(&raw);
        let one_line: String = s.replace(['\r', '\n'], " ").chars().take(120).collect();
        return Ok(("text".into(), txt.mime.clone(), one_line));
    }
    let first = &clip.reps[0];
    Ok(("other".into(), first.mime.clone(), format!("[{} {} B]", first.mime, first.len)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_history() -> (PathBuf, History) {
        let dir = std::env::temp_dir().join(format!("sy-hist-test-{}", hex::encode(sy_proto::random_bytes::<8>().unwrap())));
        let h = History::open(&dir.join("history.db"), &dir.join("blobs"), &dir.join("files")).unwrap();
        (dir, h)
    }

    fn now_ms() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
    }

    #[test]
    fn reuse_renamed_file_and_reject_stale_copy() {
        let (dir, mut h) = tmp_history();
        let make = |name: &str| Clip { reps: vec![Rep {
            mime: "application/octet-stream".into(), len: 3, file_name: Some(name.into()),
            payload: Payload::Mem(Arc::new(b"abc".to_vec())),
        }] };
        let original = h.record([1;16], 100, Direction::Down, [0;16], "a", &mut make("one")).unwrap();
        let mut other = make("other");
        other.reps[0].payload = Payload::Mem(Arc::new(b"xyz".to_vec()));
        h.record([2;16], 200, Direction::Down, [0;16], "a", &mut other).unwrap();
        let mut renamed = make("two");
        let digest = renamed.transfer_digest().unwrap();
        let reused = h.record([3;16], 99, Direction::Up, [0;16], "b", &mut renamed).unwrap();
        assert_eq!(reused.local_path, original.local_path);
        assert_eq!(h.list(1).unwrap()[0].id, original.id);
        assert_eq!(std::fs::read_dir(&h.files_dir).unwrap().count(), 2);
        let path = original.local_path.unwrap();
        std::fs::write(&path, b"def").unwrap();
        assert!(h.reuse(&digest, 3, "application/octet-stream", true, 300).unwrap().is_none());
        std::fs::remove_file(path).unwrap();
        assert!(h.reuse(&digest, 3, "application/octet-stream", true, 300).unwrap().is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn named_file_keeps_original_name_and_numbers_conflicts() {
        let (dir, mut h) = tmp_history();
        let make = |name: &str, bytes: &[u8]| Clip { reps: vec![Rep {
            mime: "application/octet-stream".into(), len: bytes.len() as u64,
            file_name: Some(name.into()), payload: Payload::Mem(Arc::new(bytes.to_vec())),
        }] };
        let a = h.record([1;16], 100, Direction::Down, [0;16], "a", &mut make("doc.txt", b"aaa")).unwrap();
        assert_eq!(a.local_path.as_ref().unwrap().file_name().unwrap().to_string_lossy(), "doc.txt");

        // Same name, different content -> numbered suffix before the extension.
        let b = h.record([2;16], 200, Direction::Down, [0;16], "b", &mut make("doc.txt", b"bbb")).unwrap();
        assert_eq!(b.local_path.as_ref().unwrap().file_name().unwrap().to_string_lossy(), "doc-2.txt");

        // Same name and content inside a different (multi-rep) clip -> reuse the stored file.
        let mut dup = make("doc.txt", b"aaa");
        dup.reps.push(Rep {
            mime: "text/plain".into(), len: 1, file_name: Some("note.txt".into()),
            payload: Payload::Mem(Arc::new(b"n".to_vec())),
        });
        let c = h.record([3;16], 300, Direction::Down, [0;16], "c", &mut dup).unwrap();
        assert_eq!(c.local_path, a.local_path);

        // Deleting one referencing item must not unlink the shared file.
        assert!(h.delete(&c.id).unwrap());
        assert!(a.local_path.as_ref().unwrap().exists());
        assert!(h.delete(&a.id).unwrap());
        assert!(!a.local_path.as_ref().unwrap().exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn record_load_and_prune() {
        let (dir, mut h) = tmp_history();
        let now = now_ms();

        // 1. Text item (inline)
        let mut c1 = Clip {
            reps: vec![Rep {
                mime: "text/plain;charset=utf-8".into(),
                len: 5,
                file_name: None,
                payload: Payload::Mem(Arc::new(b"hello".to_vec())),
            }],
        };
        let it1 = h.record([1; 16], now - 10_000, Direction::Up, [9; 16], "arch", &mut c1).unwrap();
        assert_eq!(it1.kind, "text");
        assert!(it1.local_path.is_none());

        // 2. Image item (persisted to blobs/)
        let mut c2 = Clip {
            reps: vec![Rep {
                mime: "image/png".into(),
                len: 16,
                file_name: None,
                payload: Payload::Mem(Arc::new(vec![0x89, b'P', b'N', b'G', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])),
            }],
        };
        let it2 = h.record([2; 16], now - 5_000, Direction::Down, [8; 16], "Pixel-9", &mut c2).unwrap();
        assert_eq!(it2.kind, "image");
        let img_path = it2.local_path.clone().unwrap();
        assert!(img_path.exists());
        let img_name = img_path.file_name().unwrap().to_string_lossy();
        assert!(img_name.ends_with("-Pixel-9.png"), "unexpected img_name: {img_name}");

        // 3. File item (persisted to files/)
        let mut c3 = Clip {
            reps: vec![Rep {
                mime: "application/octet-stream".into(),
                len: 10,
                file_name: Some("doc.txt".into()),
                payload: Payload::Mem(Arc::new(b"0123456789".to_vec())),
            }],
        };
        let it3 = h.record([3; 16], now, Direction::Down, [8; 16], "Pixel-9", &mut c3).unwrap();
        assert_eq!(it3.kind, "file");
        let file_path = it3.local_path.clone().unwrap();
        assert!(file_path.exists());
        let file_name = file_path.file_name().unwrap().to_string_lossy();
        assert_eq!(file_name, "doc.txt", "unexpected file_name: {file_name}");

        assert_eq!(h.list(10).unwrap().len(), 3);
        let loaded = h.load_clip(&it3.id).unwrap().unwrap();
        assert_eq!(loaded.reps[0].file_name.as_deref(), Some("doc.txt"));

        // Prune to max 1 item -> should delete it1 and it2 (and unlink img_path), keep it3
        let removed = h.prune(1, 0, 0, None).unwrap();
        assert_eq!(removed, 2);
        assert!(!img_path.exists());
        assert!(file_path.exists());
        assert_eq!(h.list(10).unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod direct_tests {
    use super::*;

    fn tmp() -> (PathBuf, History) {
        let dir = std::env::temp_dir().join(format!("sy-direct-{}", hex::encode(sy_proto::random_bytes::<8>().unwrap())));
        let h = History::open(&dir.join("h.db"), &dir.join("blobs"), &dir.join("files")).unwrap();
        (dir, h)
    }

    #[test]
    fn direct_down_persists_to_received_and_records() {
        let (dir, mut h) = tmp();
        let mut clip = Clip { reps: vec![Rep {
            mime: "application/octet-stream".into(), len: 3, file_name: Some("a.txt".into()),
            payload: Payload::Mem(Arc::new(b"abc".to_vec())),
        }] };
        let item = h.record_direct([1;16], 100, Direction::Down, [9;16], "K70", "K70", &mut clip).unwrap();
        assert_eq!(item.kind, "file");
        assert!(item.preview.contains("← K70"));
        let lp = item.local_path.unwrap();
        assert!(lp.starts_with(dir.join("received")));
        assert_eq!(lp.file_name().unwrap().to_string_lossy(), "a.txt");
        assert_eq!(std::fs::read(&lp).unwrap(), b"abc");
        assert_eq!(h.list(10).unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn direct_up_keeps_original_path_no_copy() {
        let (dir, mut h) = tmp();
        let src = dir.join("orig.bin");
        std::fs::write(&src, b"xyz").unwrap();
        let mut clip = Clip { reps: vec![Rep {
            mime: "application/octet-stream".into(), len: 3, file_name: Some("orig.bin".into()),
            payload: Payload::File(src.clone()),
        }] };
        let item = h.record_direct([2;16], 200, Direction::Up, [1;16], "me", "K70", &mut clip).unwrap();
        assert!(item.preview.contains("→ K70"));
        assert_eq!(item.local_path.unwrap(), src);
        // received/ must stay empty (no copy of the sender's own file)
        assert_eq!(std::fs::read_dir(dir.join("received")).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(dir);
    }
}
