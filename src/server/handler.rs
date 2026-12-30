use base64::Engine;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::body::Incoming;
use hyper::header::CONTENT_LENGTH;
use hyper::{Method, Request, Response, StatusCode};
use rand::TryRng;
use rand::rngs::SysRng;
use rusqlite::OptionalExtension;
use rusqlite::params;
use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

use crate::config::{AccessType, Config, SMALL_SIZE};
use crate::error::{Error, ResponseFuture, Result};
use crate::lease::Leases;
use crate::state::State;

/// Print an error to the terminal and return a future describing the error
fn handle_error<E: std::fmt::Debug>(
    file: &str,
    line: u32,
    code: StatusCode,
    message: &'static str,
    e: E,
) -> ResponseFuture {
    //if code != StatusCode::NOT_FOUND {
    error!("{file}:{line}: {message} {code} error {e:?}");
    //}
    Ok(Response::builder()
        .status(code)
        .body(Full::from(message))
        .unwrap())
}

/// Print an error to the terminal and return a body describing the error
macro_rules! handle_error {
    ($code:expr, $message:expr, $e:expr) => {
        handle_error(file!(), line!(), $code, $message, $e)
    };
}

macro_rules! tryfut {
    ($r:expr, $code:expr, $err:expr $(,)?) => {
        match $r {
            Ok(v) => v,
            Err(e) => return handle_error!($code, $err, e),
        }
    };
}

/// Construct a http ok response
fn ok_message(message: Option<String>) -> ResponseFuture {
    Ok(Response::builder()
        .status(StatusCode::OK)
        .body(match message {
            Some(message) => Full::from(message),
            None => Full::from(""),
        })
        .unwrap())
}

/// Construct a http ok response with a binary body
fn ok_binary(body: Vec<u8>) -> ResponseFuture {
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(hyper::header::CONTENT_TYPE, "application/octet-stream")
        .body(Full::from(Bytes::from(body)))
        .unwrap())
}

/// Look up a single key in a url query string.
fn query_param<'a>(query: Option<&'a str>, key: &str) -> Option<&'a str> {
    query?.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then_some(v)
    })
}

/// Construct an unauthorize http response
fn unauthorized_message() -> ResponseFuture {
    Ok(Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(
            "WWW-Authenticate",
            "Basic realm=\"mbackup\", charset=\"UTF-8\"",
        )
        .body(Full::from(""))
        .unwrap())
}

/// Check if the user has an access lever greater than or equal to level
/// If he does None is returned
/// Otherwise Some(unauthorized_message()) is returned
#[allow(clippy::result_large_err)]
fn check_auth<'a>(
    req: &Request<Incoming>,
    state: &'a State,
    level: AccessType,
) -> std::result::Result<&'a crate::config::User, ResponseFuture> {
    let auth = match req.headers().get("Authorization") {
        Some(data) => data,
        None => return Err(unauthorized_message()),
    };

    let auth = match auth.to_str() {
        Ok(data) => data,
        Err(_) => return Err(unauthorized_message()),
    };

    for user in state.config.users.iter() {
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD
                .encode(format!("{}:{}", user.name, user.password))
        );
        if !bool::from(expected.as_bytes().ct_eq(auth.as_bytes())) {
            continue;
        }
        if level != AccessType::Get && user.max_root_age.is_some() {
            // Do not allow users with max age to do none get requests
            return Err(unauthorized_message());
        }
        if user.access_level >= level {
            return Ok(user);
        }
    }

    Err(unauthorized_message())
}

/// Validate that a string is a valid hex encoding of a 256bit hash
fn check_hash(name: &str) -> Result<()> {
    if name.len() != 64 {
        return Err(Error::Server("wrong hash length"));
    }
    for c in name.chars() {
        if c.is_ascii_digit() {
            continue;
        }
        if ('a'..='f').contains(&c) {
            continue;
        }
        return Err(Error::Server("hash character not lowercase hex"));
    }
    Ok(())
}

fn chunk_path(data_dir: &str, bucket: &str, chunk: &str) -> String {
    format!(
        "{}/data/{}/{}/{}",
        data_dir,
        bucket,
        &chunk[..2],
        &chunk[2..]
    )
}

/// Write data for a large chunk to a temp file and fsync it. This does not need the writer lock.
fn write_temp_chunk(config: &Config, bucket: &str, hash: &str, data: &[u8]) -> Result<String> {
    std::fs::create_dir_all(format!("{}/data/upload/{}", config.data_dir, bucket))
        .map_err(|_| Error::Server("Could not create upload folder"))?;
    let temp_path = format!(
        "{}/data/upload/{}/{}_{}",
        config.data_dir,
        bucket,
        hash,
        SysRng.try_next_u64()?
    );
    let written = std::fs::File::create(&temp_path).and_then(|mut file| {
        file.write_all(data)?;
        file.sync_all()
    });
    if written.is_err() {
        let _ = std::fs::remove_file(&temp_path);
        return Err(Error::Server("Write failed"));
    }
    Ok(temp_path)
}

/// Move a temp file into place and then record it in the DB, so a row always implies that the
/// data is stored. Returns true if a new row was inserted. The writer lock must be held.
fn commit_chunk_file(
    conn: &mut rusqlite::Connection,
    config: &Config,
    bucket: &str,
    bucket_id: i64,
    hash: &str,
    size: usize,
    temp_path: &str,
) -> Result<bool> {
    let result = (|| {
        if do_check_chunk_exists(conn, bucket_id, hash)? {
            return Ok(false);
        }
        let path = chunk_path(&config.data_dir, bucket, hash);
        let dir = format!("{}/data/{}/{}", config.data_dir, bucket, &hash[..2]);
        std::fs::create_dir_all(&dir)
            .map_err(|_| Error::Server("Could not create bucket folder"))?;
        std::fs::rename(temp_path, path).map_err(|_| Error::Server("Move failed"))?;
        std::fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|_| Error::Server("Sync failed"))?;
        conn.execute(
            "INSERT INTO chunks (bucket, hash, size, time, has_content) \
             VALUES (?, ?, ?, strftime('%s', 'now'), FALSE)",
            params![bucket_id, hash, size as i64],
        )?;
        Ok(true)
    })();
    // A no-op if the file was moved into place
    let _ = std::fs::remove_file(temp_path);
    result
}

/// Put a chunk into the chunk archive
async fn handle_put_chunk(
    bucket: String,
    chunk: String,
    req: Request<Incoming>,
    state: Arc<State>,
) -> ResponseFuture {
    if let Err(res) = check_auth(&req, &state, AccessType::Put) {
        warn!("Unauthorized access for put chunk {bucket}/{chunk}");
        return res;
    }

    tryfut!(
        check_hash(bucket.as_ref()),
        StatusCode::BAD_REQUEST,
        "Bad bucket"
    );
    tryfut!(
        check_hash(chunk.as_ref()),
        StatusCode::BAD_REQUEST,
        "Bad chunk"
    );

    // Check if the chunk is already there.
    let bucket_id = ensure_bucket(&state, &bucket)?;
    let state2 = Arc::clone(&state);
    let chunk2 = chunk.clone();
    if tryfut!(
        tokio::task::spawn_blocking(move || {
            do_check_chunk_exists(&mut state2.conn.lock().unwrap(), bucket_id, &chunk2)
        })
        .await
        .map_err(|_| crate::error::Error::Server("blocking task panicked"))
        .and_then(|r| r),
        StatusCode::INTERNAL_SERVER_ERROR,
        "do_check_chunk_exists failed"
    ) {
        state.stat.put_chunk_already_there.inc();
        return handle_error!(StatusCode::CONFLICT, "Already there", "");
    }

    let mut v = Vec::new();
    let mut body = req.into_body();
    while let Some(chunk) = body.frame().await {
        let chunk = match chunk?.into_data() {
            Ok(v) => v,
            Err(_) => continue,
        };
        v.extend_from_slice(&chunk);
        if v.len() > 1024 * 1024 * 1024 {
            return handle_error!(StatusCode::BAD_REQUEST, "Content too large", "");
        }
    }

    let len = v.len();
    state.stat.put_chunk_bytes.add(len);

    // Small content is stored directly in the DB
    if len < SMALL_SIZE {
        state.stat.put_chunk_small.inc();
        let state2 = Arc::clone(&state);
        let chunk2 = chunk.clone();
        tryfut!(
            tokio::task::spawn_blocking(move || -> crate::error::Result<()> {
                let mut conn = state2.conn.lock().unwrap();
                // Someone else may have stored it while we received the content
                if do_check_chunk_exists(&mut conn, bucket_id, &chunk2)? {
                    return Ok(());
                }
                let tx = conn.transaction()?;
                tx.execute(
                    "INSERT INTO chunks (bucket, hash, size, time, has_content) VALUES (?, ?, ?, strftime('%s', 'now'), TRUE)",
                    params![bucket_id, &chunk2, v.len() as i64],
                )?;
                let id = tx.last_insert_rowid();
                tx.execute(
                    "INSERT INTO chunk_content (chunk_id, content) VALUES (?, ?)",
                    params![id, &v],
                )?;
                tx.commit()?;
                Ok(())
            })
            .await
            .map_err(|_| crate::error::Error::Server("blocking task panicked"))
            .and_then(|r| r),
            StatusCode::INTERNAL_SERVER_ERROR,
            "Insert failed",
        );
    } else {
        state.stat.put_chunk_large.inc();
        let state2 = Arc::clone(&state);
        let bucket2 = bucket.clone();
        let chunk2 = chunk.clone();
        tryfut!(
            tokio::task::spawn_blocking(move || {
                let temp_path = write_temp_chunk(&state2.config, &bucket2, &chunk2, &v)?;
                commit_chunk_file(
                    &mut state2.conn.lock().unwrap(),
                    &state2.config,
                    &bucket2,
                    bucket_id,
                    &chunk2,
                    v.len(),
                    &temp_path,
                )
            })
            .await
            .map_err(|_| crate::error::Error::Server("blocking task panicked"))
            .and_then(|r| r),
            StatusCode::INTERNAL_SERVER_ERROR,
            "Store chunk on disk failed"
        );
    }
    info!("{}:{}: put chunk {} success", file!(), line!(), chunk);

    ok_message(None)
}

fn do_check_chunk_exists(
    conn: &mut rusqlite::Connection,
    bucket_id: i64,
    chunk: &str,
) -> Result<bool> {
    let mut stmt = conn.prepare("SELECT id FROM chunks WHERE bucket=? AND hash=?")?;
    let mut rows = stmt.query(params![bucket_id, chunk])?;
    Ok(rows.next()?.is_some())
}

/// Get a chunk from the archive
async fn handle_get_chunk(
    bucket: String,
    chunk: String,
    req: Request<Incoming>,
    state: Arc<State>,
    head: bool,
) -> ResponseFuture {
    if let Err(res) = check_auth(
        &req,
        &state,
        if head {
            AccessType::Put
        } else {
            AccessType::Get
        },
    ) {
        warn!("Unauthorized access for get chunk {bucket}/{chunk}");
        return res;
    }

    tryfut!(
        check_hash(bucket.as_ref()),
        StatusCode::BAD_REQUEST,
        "Bad bucket"
    );
    tryfut!(
        check_hash(chunk.as_ref()),
        StatusCode::BAD_REQUEST,
        "Bad chunk"
    );

    // An unknown bucket has never had a chunk written, so the chunk cannot exist.
    let bucket_id = match lookup_bucket(&state, &bucket) {
        Some(id) => id,
        None => {
            if head {
                state.stat.get_chunk_head_missing.inc();
            } else {
                state.stat.get_chunk_missing.inc();
            }
            return handle_error!(StatusCode::NOT_FOUND, "Not found", chunk);
        }
    };
    let pool = Arc::clone(&state.read_pool);
    let chunk2 = chunk.clone();
    let (content, size) = match tryfut!(
        tokio::task::spawn_blocking(move || {
            let mut conn = pool.acquire();
            do_get_chunk(&mut conn, bucket_id, &chunk2, head)
        })
        .await
        .map_err(|_| crate::error::Error::Server("blocking task panicked"))
        .and_then(|r| r),
        StatusCode::INTERNAL_SERVER_ERROR,
        "Database error"
    ) {
        Some(x) => x,
        None => {
            if head {
                state.stat.get_chunk_head_missing.inc();
            } else {
                state.stat.get_chunk_missing.inc();
            }
            return handle_error!(StatusCode::NOT_FOUND, "Not found", chunk);
        }
    };

    if head {
        state.stat.get_chunk_head_found.inc();
        info!("{}:{}: head chunk {} success", file!(), line!(), chunk);
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_LENGTH, size)
            .body(Full::from(""))
            .unwrap());
    }
    let content = match content {
        Some(content) => {
            state.stat.get_chunk_small.inc();
            content
        }
        None => {
            state.stat.get_chunk_large.inc();
            let path = chunk_path(&state.config.data_dir, &bucket, &chunk);
            match std::fs::read(path) {
                //TODO use tokio for async fileread
                Ok(data) => data,
                Err(e) => {
                    return handle_error!(StatusCode::INTERNAL_SERVER_ERROR, "Chunk missing", e);
                }
            }
        }
    };
    state.stat.get_chunk_bytes.add(size as usize);
    info!("{}:{}: get chunk {} success", file!(), line!(), chunk);
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_LENGTH, size)
        .body(Full::from(content))
        .unwrap())
}

fn do_get_chunk(
    conn: &mut rusqlite::Connection,
    bucket_id: i64,
    chunk: &str,
    head: bool,
) -> Result<Option<(Option<Vec<u8>>, i64)>> {
    let mut stmt =
        conn.prepare("SELECT id, has_content, size FROM chunks WHERE bucket=? AND hash=?")?;

    let mut rows = stmt.query(params![bucket_id, chunk])?;
    let (_id, content, size) = match rows.next()? {
        Some(row) => {
            let id: i64 = row.get(0)?;
            // TODO(rav): Make has_content NOT NULL in the database
            let has_content: Option<bool> = row.get(1)?;
            let has_content = has_content == Some(true);
            let size: i64 = row.get(2)?;
            if !head && has_content {
                let mut stmt =
                    conn.prepare("SELECT content FROM chunk_content WHERE chunk_id = ?")?;
                let mut rows = stmt.query(params![id])?;
                match rows.next()? {
                    Some(v) => (id, v.get(0)?, size),
                    None => {
                        return Ok(None);
                    }
                }
            } else {
                (id, None, size)
            }
        }
        None => {
            return Ok(None);
        }
    };
    Ok(Some((content, size)))
}

/// Look up the small integer id for a bucket, or `None` if it has never been written.
fn lookup_bucket(state: &State, bucket: &str) -> Option<i64> {
    let buckets = state.buckets.read().unwrap();
    buckets.get(bucket).copied()
}

/// Look up the small integer id for a bucket, creating it if needed.
fn ensure_bucket(state: &State, bucket: &str) -> Result<i64> {
    if let Some(id) = lookup_bucket(state, bucket) {
        return Ok(id);
    }
    let id = {
        let conn = state.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO buckets (bucket) VALUES (?)",
            params![bucket],
        )?;
        conn.query_row(
            "SELECT id FROM buckets WHERE bucket = ?",
            params![bucket],
            |row| row.get(0),
        )?
    };
    let mut buckets = state.buckets.write().unwrap();
    buckets.insert(bucket.to_string(), id);
    Ok(id)
}

fn do_delete_chunks(
    conn: &mut rusqlite::Connection,
    bucket: &str,
    bucket_id: i64,
    chunks: &[&str],
    config: &Config,
) -> Result<usize> {
    if chunks.is_empty() {
        return Ok(0);
    }

    let tx = conn.transaction()?;

    // bucket=? binds the integer id; the remaining placeholders bind the chunk hashes.
    let mut qp: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(chunks.len() + 1);
    qp.push(&bucket_id);
    for chunk in chunks {
        qp.push(chunk);
    }

    let mut internal_chunks = Vec::new();
    let mut external_paths = Vec::new();
    let mut prefixes: Vec<i64> = Vec::new();
    {
        let mut stmt = tx.prepare(&format!(
            "SELECT id, hash, has_content FROM chunks WHERE bucket=? AND hash IN (?{})",
            ", ?".repeat(chunks.len() - 1)
        ))?;

        for row in stmt.query_map(qp.as_slice(), |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })? {
            // TODO(rav): Make has_content NOT NULL in the database
            let (id, chunk, has_content): (usize, String, Option<bool>) = row?;
            let has_content = has_content == Some(true);
            if has_content {
                internal_chunks.push(id);
            } else {
                external_paths.push(chunk_path(&config.data_dir, bucket, &chunk));
            }
            let prefix = crate::tombstone::hash_prefix64(&chunk)
                .ok_or(Error::Server("Bad hash in chunks table"))?;
            prefixes.push(prefix as i64);
        }
    }

    if !internal_chunks.is_empty() {
        tx.execute(
            &format!(
                "DELETE FROM chunk_content WHERE chunk_id IN (?{})",
                ", ?".repeat(internal_chunks.len() - 1)
            ),
            rusqlite::params_from_iter(internal_chunks.iter()),
        )?;
    }

    let count = tx.execute(
        &format!(
            "DELETE FROM chunks WHERE bucket=? AND hash IN (?{})",
            ", ?".repeat(chunks.len() - 1)
        ),
        qp.as_slice(),
    )?;

    {
        let mut stmt = tx.prepare("INSERT INTO deleted (bucket, prefix) VALUES (?, ?)")?;
        for prefix in &prefixes {
            stmt.execute(params![bucket_id, prefix])?;
        }
    }

    // Kept for clients that predate the tombstone log; they still invalidate on this timestamp.
    tx.execute(
        "REPLACE INTO deletes VALUES (?, strftime('%s', 'now'))",
        params![bucket],
    )?;

    tx.commit()?;

    // Only unlink once the removal is durable. A crash here leaks a file whose row is already
    // gone, which is harmless; unlinking first could leave rows pointing at missing data.
    for path in external_paths {
        match std::fs::remove_file(path) {
            Ok(_) => (),
            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err(Error::Server("Delete failed")),
        }
    }

    Ok(count)
}

/// Batch-upload multiple chunks in a single request.
/// Body format (repeated until EOF):
///   [64 ASCII hex hash]['\0'][4-byte LE u32 encrypted-data-len][encrypted-data]
/// Storage follows the same SMALL_SIZE rule as individual PUT: small chunks go into
/// the SQLite chunk_content table, large chunks are written to disk.
/// Chunks that already exist are silently skipped.
/// Response body: decimal count of newly inserted chunks.
async fn handle_put_chunks(
    bucket: String,
    req: Request<Incoming>,
    state: Arc<State>,
) -> ResponseFuture {
    if let Err(res) = check_auth(&req, &state, AccessType::Put) {
        warn!("Unauthorized access for batch put chunks {bucket}");
        return res;
    }
    tryfut!(
        check_hash(bucket.as_ref()),
        StatusCode::BAD_REQUEST,
        "Bad bucket"
    );

    let mut v = Vec::new();
    let mut body = req.into_body();
    while let Some(frame) = body.frame().await {
        let chunk = match frame?.into_data() {
            Ok(d) => d,
            Err(_) => continue,
        };
        v.extend_from_slice(&chunk);
        if v.len() > 64 * 1024 * 1024 {
            return handle_error!(StatusCode::BAD_REQUEST, "Too much data", "");
        }
    }

    let v_len = v.len();
    let state2 = Arc::clone(&state);
    let bucket_id = ensure_bucket(&state, &bucket)?;
    let bucket2 = bucket.clone();
    let (already_there, small_inserted, large_inserted) = tryfut!(
        tokio::task::spawn_blocking(move || {
            do_put_chunks(&state2.conn, &state2.config, &bucket2, bucket_id, &v)
        })
        .await
        .map_err(|_| crate::error::Error::Server("blocking task panicked"))
        .and_then(|r| r),
        StatusCode::INTERNAL_SERVER_ERROR,
        "do_put_chunks failed"
    );
    state.stat.put_chunks_count.inc();
    state.stat.put_chunk_bytes.add(v_len);
    state.stat.put_chunk_already_there.add(already_there);
    state.stat.put_chunk_small.add(small_inserted);
    state.stat.put_chunk_large.add(large_inserted);
    let total_inserted = small_inserted + large_inserted;
    info!(
        "{}:{}: put chunks {} inserted {} chunks ({} small, {} large, {} already there)",
        file!(),
        line!(),
        bucket,
        total_inserted,
        small_inserted,
        large_inserted,
        already_there
    );
    ok_message(Some(format!("{total_inserted}")))
}

fn do_put_chunks(
    writer: &Mutex<rusqlite::Connection>,
    config: &Config,
    bucket: &str,
    bucket_id: i64,
    data: &[u8],
) -> Result<(usize, usize, usize)> {
    // First pass: parse all records and validate, collecting what needs inserting.
    struct ChunkRecord<'d> {
        hash: String,
        size: usize,
        data: &'d [u8],
    }
    let mut records: Vec<ChunkRecord> = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let header = rest
            .split_off(..64 + 1 + 4)
            .ok_or_else(|| Error::Server("Truncated batch record"))?;
        let hash_str =
            std::str::from_utf8(&header[..64]).map_err(|_| Error::Server("Bad hash encoding"))?;
        check_hash(hash_str)?;
        if header[64] != b'\0' {
            return Err(Error::Server("Missing record separator"));
        }
        let chunk_size = u32::from_le_bytes(header[65..69].try_into().unwrap()) as usize;
        let data = rest
            .split_off(..chunk_size)
            .ok_or_else(|| Error::Server("Truncated chunk data"))?;
        records.push(ChunkRecord {
            hash: hash_str.to_string(),
            size: chunk_size,
            data,
        });
    }

    // Second pass: find the missing chunks.  Small chunks go into the DB in one transaction.
    // Large chunks are written to temp files without holding the writer lock and then
    // committed individually (matching handle_put_chunk).
    let mut small: Vec<&ChunkRecord> = Vec::new();
    let mut large: Vec<&ChunkRecord> = Vec::new();
    {
        let conn = writer.lock().unwrap();
        let mut exists_stmt = conn.prepare("SELECT id FROM chunks WHERE bucket=? AND hash=?")?;
        for rec in &records {
            // Check existence once so we can skip both DB and disk work.
            let exists = exists_stmt
                .query(params![bucket_id, rec.hash])?
                .next()?
                .is_some();
            if !exists {
                if rec.size < SMALL_SIZE {
                    small.push(rec);
                } else {
                    large.push(rec);
                }
            }
        }
    }

    let mut temp_paths = Vec::with_capacity(large.len());
    for rec in &large {
        temp_paths.push(write_temp_chunk(config, bucket, &rec.hash, rec.data)?);
    }

    let mut conn = writer.lock().unwrap();
    let mut small_inserted = 0;
    let mut large_inserted = 0;

    // Batch-insert all small chunks in one transaction.
    if !small.is_empty() {
        let tx = conn.transaction()?;
        for rec in &small {
            // Someone else may have stored it since the first check
            let inserted = tx.execute(
                "INSERT INTO chunks (bucket, hash, size, time, has_content) \
                 SELECT ?1, ?2, ?3, strftime('%s', 'now'), TRUE \
                 WHERE NOT EXISTS (SELECT 1 FROM chunks WHERE bucket=?1 AND hash=?2)",
                params![bucket_id, rec.hash, rec.size as i64],
            )?;
            if inserted > 0 {
                let id = tx.last_insert_rowid();
                tx.execute(
                    "INSERT OR IGNORE INTO chunk_content (chunk_id, content) VALUES (?, ?)",
                    params![id, rec.data],
                )?;
                small_inserted += 1;
            }
        }
        tx.commit()?;
    }

    // Move large chunks into place.
    for (rec, temp_path) in large.iter().zip(&temp_paths) {
        if commit_chunk_file(
            &mut conn, config, bucket, bucket_id, &rec.hash, rec.size, temp_path,
        )? {
            large_inserted += 1;
        }
    }

    let already_there = records.len() - small_inserted - large_inserted;
    Ok((already_there, small_inserted, large_inserted))
}

/// Check which chunks from a submitted list exist in the archive.
/// Request body: null-delimited list of chunk hashes.
/// Response body: null-delimited list of hashes that exist.
async fn handle_has_chunks(
    bucket: String,
    req: Request<Incoming>,
    state: Arc<State>,
) -> ResponseFuture {
    if let Err(res) = check_auth(&req, &state, AccessType::Put) {
        warn!("Unauthorized access for has chunks {bucket}");
        return res;
    }

    tryfut!(
        check_hash(bucket.as_ref()),
        StatusCode::BAD_REQUEST,
        "Bad bucket"
    );

    let mut v = Vec::new();
    let mut body = req.into_body();
    while let Some(frame) = body.frame().await {
        let chunk = match frame?.into_data() {
            Ok(v) => v,
            Err(_) => continue,
        };
        v.extend_from_slice(&chunk);
        if v.len() >= 1024 * 1024 {
            return handle_error!(StatusCode::BAD_REQUEST, "Too much data", "");
        }
    }

    let s = tryfut!(String::from_utf8(v), StatusCode::BAD_REQUEST, "Bad chunks");
    if s.is_empty() {
        return ok_message(Some(String::new()));
    }
    for chunk in s.split('\0') {
        tryfut!(check_hash(chunk), StatusCode::BAD_REQUEST, "Bad chunk");
    }

    state.stat.has_chunks_count.inc();
    // A bucket that has never been written simply contains none of the queried chunks.
    let bucket_id = match lookup_bucket(&state, &bucket) {
        Some(id) => id,
        None => return ok_message(Some(String::new())),
    };
    let pool = Arc::clone(&state.read_pool);
    let existing = tryfut!(
        tokio::task::spawn_blocking(move || {
            let chunks: Vec<&str> = s.split('\0').collect();
            let mut conn = pool.acquire();
            do_has_chunks(&mut conn, bucket_id, &chunks)
        })
        .await
        .map_err(|_| crate::error::Error::Server("blocking task panicked"))
        .and_then(|r| r),
        StatusCode::INTERNAL_SERVER_ERROR,
        "do_has_chunks failed"
    );
    ok_message(Some(existing))
}

fn do_has_chunks(
    conn: &mut rusqlite::Connection,
    bucket_id: i64,
    chunks: &[&str],
) -> Result<String> {
    debug_assert!(!chunks.is_empty());
    let mut qp: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(chunks.len() + 1);
    qp.push(&bucket_id);
    for chunk in chunks {
        qp.push(chunk);
    }
    let mut stmt = conn.prepare(&format!(
        "SELECT hash FROM chunks WHERE bucket=? AND hash IN (?{})",
        ", ?".repeat(chunks.len() - 1)
    ))?;

    let mut ans = String::new();
    for row in stmt.query_map(qp.as_slice(), |row| row.get(0))? {
        let hash: String = row?;
        if !ans.is_empty() {
            ans.push('\0');
        }
        ans.push_str(&hash);
    }
    Ok(ans)
}

async fn handle_delete_chunk(
    bucket: String,
    chunk: String,
    req: Request<Incoming>,
    state: Arc<State>,
) -> ResponseFuture {
    if let Err(res) = check_auth(&req, &state, AccessType::Delete) {
        warn!("Unauthorized access for delete chunk {bucket}/{chunk}");
        return res;
    }
    state.stat.delete_chunk_count.inc();

    tryfut!(
        check_hash(bucket.as_ref()),
        StatusCode::BAD_REQUEST,
        "Bad bucket"
    );
    tryfut!(
        check_hash(chunk.as_ref()),
        StatusCode::BAD_REQUEST,
        "Bad chunk"
    );
    let bucket_id = ensure_bucket(&state, &bucket)?;
    let token = lease_token(&req);
    let bucket2 = bucket.clone();
    let chunk2 = chunk.clone();
    let count = tryfut!(
        locked(&state, move |state, conn, leases| {
            if !leases.holds_frozen(&bucket2, &token, Instant::now()) {
                return Ok(Err(NOT_FROZEN));
            }
            do_delete_chunks(conn, &bucket2, bucket_id, &[&chunk2], &state.config).map(Ok)
        })
        .await,
        StatusCode::INTERNAL_SERVER_ERROR,
        "do_delete_chunks failed"
    );
    let count = match count {
        Ok(count) => count,
        Err((code, message)) => return handle_error!(code, message, bucket),
    };
    state.stat.chunks_deleted.add(count);
    if count != 1 {
        return handle_error!(StatusCode::NOT_FOUND, "Missing chunk", "");
    }
    info!("{}:{}: delete chunk {} success", file!(), line!(), chunk);
    ok_message(None)
}

async fn handle_delete_chunks(
    bucket: String,
    req: Request<Incoming>,
    state: Arc<State>,
) -> ResponseFuture {
    if let Err(res) = check_auth(&req, &state, AccessType::Delete) {
        warn!("Unauthorized access for delete chunks {bucket}");
        return res;
    }
    state.stat.delete_chunks_count.inc();

    tryfut!(
        check_hash(bucket.as_ref()),
        StatusCode::BAD_REQUEST,
        "Bad bucket"
    );

    let mut v = Vec::new();
    let token = lease_token(&req);
    let mut body = req.into_body();

    while let Some(frame) = body.frame().await {
        let chunk = match frame?.into_data() {
            Ok(v) => v,
            Err(_) => continue,
        };
        v.extend_from_slice(&chunk);
        if v.len() >= 1024 * 1024 * 256 {
            return handle_error!(StatusCode::BAD_REQUEST, "Too much data", "");
        }
    }

    let s = tryfut!(String::from_utf8(v), StatusCode::BAD_REQUEST, "Bad chunks");
    let chunk_count = {
        let chunks: Vec<&str> = s.split('\0').collect();
        for chunk in chunks.iter() {
            tryfut!(check_hash(chunk), StatusCode::BAD_REQUEST, "Bad chunk");
        }
        chunks.len()
    };
    let bucket_id = ensure_bucket(&state, &bucket)?;
    let bucket2 = bucket.clone();
    let count = tryfut!(
        locked(&state, move |state, conn, leases| {
            if !leases.holds_frozen(&bucket2, &token, Instant::now()) {
                return Ok(Err(NOT_FROZEN));
            }
            let chunks: Vec<&str> = s.split('\0').collect();
            do_delete_chunks(conn, &bucket2, bucket_id, &chunks, &state.config).map(Ok)
        })
        .await,
        StatusCode::INTERNAL_SERVER_ERROR,
        "do_delete_chunks failed"
    );
    let count = match count {
        Ok(count) => count,
        Err((code, message)) => return handle_error!(code, message, bucket),
    };
    state.stat.chunks_deleted.add(count);
    if count != chunk_count {
        return handle_error!(StatusCode::NOT_FOUND, "Missing chunk", "");
    }
    info!(
        "{}:{}: delete chunks {} deleted {} chunks",
        file!(),
        line!(),
        bucket,
        count
    );
    ok_message(None)
}

async fn handle_list_chunks(
    bucket: String,
    req: Request<Incoming>,
    state: Arc<State>,
) -> ResponseFuture {
    let validate = req.uri().query().is_some_and(|q| q.contains("validate"));

    match check_auth(
        &req,
        &state,
        if validate {
            AccessType::Get
        } else {
            AccessType::Put
        },
    ) {
        Err(res) => {
            warn!("Unauthorized access for list chunks {bucket}");
            return res;
        }
        Ok(u) if u.access_level == AccessType::Get && u.max_root_age.is_some() => {
            warn!("Get user cannot access chunk list if max age is specified");
            return unauthorized_message();
        }
        Ok(_) => (),
    }

    tryfut!(
        check_hash(bucket.as_ref()),
        StatusCode::BAD_REQUEST,
        "Bad bucket"
    );

    state.stat.list_chunks_count.inc();
    // An unknown bucket has no chunks; return an empty list rather than 404.
    let bucket_id = match lookup_bucket(&state, &bucket) {
        Some(id) => id,
        None => return ok_message(Some(String::new())),
    };
    let state2 = Arc::clone(&state);
    let pool = Arc::clone(&state.read_pool);
    let bucket2 = bucket.clone();
    let ans = tryfut!(
        tokio::task::spawn_blocking(move || {
            let mut conn = pool.acquire();
            do_list_chunks(&mut conn, &state2.config, &bucket2, bucket_id, validate)
        })
        .await
        .map_err(|_| crate::error::Error::Server("blocking task panicked"))
        .and_then(|r| r),
        StatusCode::INTERNAL_SERVER_ERROR,
        "do_list_chunks failed"
    );
    state.stat.list_chunks_entries.inc();
    ok_message(Some(ans))
}

fn do_list_chunks(
    conn: &mut rusqlite::Connection,
    config: &Config,
    bucket: &str,
    bucket_id: i64,
    validate: bool,
) -> Result<String> {
    let mut ans = "".to_string();
    // TODO(rav): For some reason, it is taking much longer with a WHERE clause,
    // than it takes to do a full scan and a manual filter.
    // let mut stmt = conn.prepare("SELECT hash, size, has_content FROM chunks WHERE bucket=?")?;
    // let rows = stmt.query_map(params![bucket], |row| {
    //     Ok(Some((row.get(0)?, row.get(1)?, row.get(2)?)))
    // })?;
    let mut stmt = conn.prepare("SELECT hash, size, has_content, bucket FROM chunks")?;
    let rows = stmt.query_map(params![], |row| {
        let b: i64 = row.get(3)?;
        if b == bucket_id {
            Ok(Some((row.get(0)?, row.get(1)?, row.get(2)?)))
        } else {
            Ok(None)
        }
    })?;

    for row in rows {
        // TODO(rav): Make has_content NOT NULL in the database
        let (chunk, size, has_content): (String, i64, Option<bool>) = match row? {
            Some(row) => row,
            None => continue,
        };
        let has_content = has_content == Some(true);
        if validate {
            let content_size = if has_content {
                // TODO(rav): Join with content table
                size
            } else {
                let path = chunk_path(&config.data_dir, bucket, &chunk);
                match std::fs::metadata(path) {
                    Ok(md) => md.len() as i64,
                    Err(ref e) if e.kind() == std::io::ErrorKind::NotFound => -1,
                    Err(_) => return Err(Error::Server("Unable to access metadata")),
                }
            };
            writeln!(ans, "{chunk} {size} {content_size}").unwrap();
        } else {
            writeln!(ans, "{chunk} {size}").unwrap();
        }
    }
    Ok(ans)
}

async fn handle_get_status(
    bucket: String,
    req: Request<Incoming>,
    state: Arc<State>,
) -> ResponseFuture {
    if let Err(res) = check_auth(&req, &state, AccessType::Put) {
        warn!("Unauthorized access for get status {bucket}");
        return res;
    }
    tryfut!(
        check_hash(bucket.as_ref()),
        StatusCode::BAD_REQUEST,
        "Bad bucket"
    );

    state.stat.get_status_count.inc();

    let pool = Arc::clone(&state.read_pool);
    let bucket2 = bucket.clone();
    let time = tryfut!(
        tokio::task::spawn_blocking(move || {
            let mut conn = pool.acquire();
            do_get_status(&mut conn, &bucket2)
        })
        .await
        .map_err(|_| crate::error::Error::Server("blocking task panicked"))
        .and_then(|r| r),
        StatusCode::INTERNAL_SERVER_ERROR,
        "Database error",
    );
    ok_message(Some(format!("{time}")))
}

fn do_get_status(conn: &mut rusqlite::Connection, bucket: &str) -> Result<i64> {
    let mut stmt = conn.prepare("SELECT time FROM deletes WHERE bucket=?")?;
    let mut rows = stmt.query(params![bucket])?;
    match rows.next()? {
        Some(row) => Ok(row.get(0)?),
        None => Ok(0),
    }
}

/// `(latest, floor)` for a bucket. `latest` is the newest tombstone sequence number, `floor` the
/// oldest watermark that can still be served incrementally. A client outside `floor..=latest`
/// has to rebuild its cache from scratch.
fn do_delete_status(conn: &mut rusqlite::Connection, bucket_id: i64) -> Result<(i64, i64)> {
    let floor: i64 = conn
        .query_row(
            "SELECT floor FROM deleted_floor WHERE bucket=?",
            params![bucket_id],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(0);
    let latest: Option<i64> = conn.query_row(
        "SELECT MAX(id) FROM deleted WHERE bucket=?",
        params![bucket_id],
        |row| row.get(0),
    )?;
    Ok((latest.unwrap_or(floor), floor))
}

async fn handle_delete_status(
    bucket: String,
    req: Request<Incoming>,
    state: Arc<State>,
) -> ResponseFuture {
    if let Err(res) = check_auth(&req, &state, AccessType::Put) {
        warn!("Unauthorized access for delete status {bucket}");
        return res;
    }
    tryfut!(
        check_hash(bucket.as_ref()),
        StatusCode::BAD_REQUEST,
        "Bad bucket"
    );

    state.stat.delete_status_count.inc();
    // A bucket that has never been written has no tombstones: latest = floor = 0.
    let bucket_id = match lookup_bucket(&state, &bucket) {
        Some(id) => id,
        None => return ok_message(Some("0 0".to_string())),
    };
    let pool = Arc::clone(&state.read_pool);
    let (latest, floor) = tryfut!(
        tokio::task::spawn_blocking(move || {
            let mut conn = pool.acquire();
            do_delete_status(&mut conn, bucket_id)
        })
        .await
        .map_err(|_| crate::error::Error::Server("blocking task panicked"))
        .and_then(|r| r),
        StatusCode::INTERNAL_SERVER_ERROR,
        "Database error",
    );
    ok_message(Some(format!("{latest} {floor}")))
}

/// `Ok(None)` means the requested watermark cannot be served incrementally.
fn do_get_deleted(
    conn: &mut rusqlite::Connection,
    bucket_id: i64,
    since: i64,
    prefix_bits: u8,
) -> Result<Option<(Vec<u8>, usize)>> {
    let (latest, floor) = do_delete_status(conn, bucket_id)?;
    // since > latest means the client's watermark predates a server database reset.
    if since < floor || since > latest {
        return Ok(None);
    }
    let mut values: Vec<u64> = Vec::new();
    let mut stmt = conn.prepare("SELECT prefix FROM deleted WHERE bucket=? AND id>? AND id<=?")?;
    for row in stmt.query_map(params![bucket_id, since, latest], |row| {
        row.get::<_, i64>(0)
    })? {
        values.push(crate::tombstone::truncate(row? as u64, prefix_bits));
    }
    let body = crate::tombstone::encode(&mut values, prefix_bits, latest);
    Ok(Some((body, values.len())))
}

async fn handle_get_deleted(
    bucket: String,
    req: Request<Incoming>,
    state: Arc<State>,
) -> ResponseFuture {
    if let Err(res) = check_auth(&req, &state, AccessType::Put) {
        warn!("Unauthorized access for get deleted {bucket}");
        return res;
    }
    tryfut!(
        check_hash(bucket.as_ref()),
        StatusCode::BAD_REQUEST,
        "Bad bucket"
    );

    let since = match query_param(req.uri().query(), "since").map(|v| v.parse::<i64>()) {
        Some(Ok(v)) if v >= 0 => v,
        _ => return handle_error!(StatusCode::BAD_REQUEST, "Missing or bad since", ""),
    };

    state.stat.get_deleted_count.inc();
    let prefix_bits = crate::tombstone::DEFAULT_PREFIX_BITS;

    // An unknown bucket has no tombstones (latest = 0): serve an empty list for a since of 0,
    // and treat any higher watermark as unservable so the client rebuilds from the chunk list.
    let bucket_id = match lookup_bucket(&state, &bucket) {
        Some(id) => id,
        None if since == 0 => {
            return ok_binary(crate::tombstone::encode(&mut Vec::new(), prefix_bits, 0));
        }
        None => return handle_error!(StatusCode::GONE, "Watermark too old", since),
    };
    let pool = Arc::clone(&state.read_pool);
    let body = tryfut!(
        tokio::task::spawn_blocking(move || {
            let mut conn = pool.acquire();
            do_get_deleted(&mut conn, bucket_id, since, prefix_bits)
        })
        .await
        .map_err(|_| crate::error::Error::Server("blocking task panicked"))
        .and_then(|r| r),
        StatusCode::INTERNAL_SERVER_ERROR,
        "do_get_deleted failed"
    );
    match body {
        Some((body, entries)) => {
            state.stat.get_deleted_entries.add(entries);
            info!(
                "{}:{}: deleted list for {} since {} is {} entries in {} bytes",
                file!(),
                line!(),
                bucket,
                since,
                entries,
                body.len()
            );
            ok_binary(body)
        }
        None => handle_error!(StatusCode::GONE, "Watermark too old", since),
    }
}

async fn handle_get_roots(
    bucket: String,
    req: Request<Incoming>,
    state: Arc<State>,
) -> ResponseFuture {
    let earliest_root = match check_auth(&req, &state, AccessType::Get) {
        Err(res) => {
            warn!("Unauthorized access for get roots {bucket}");
            return res;
        }
        Ok(u) => u.max_root_age.map(|v| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                - v * 60 * 60 * 24
        }),
    };
    tryfut!(
        check_hash(bucket.as_ref()),
        StatusCode::BAD_REQUEST,
        "Bad bucket"
    );

    state.stat.get_roots_count.inc();
    // LIMIT response to only new roots
    let pool = Arc::clone(&state.read_pool);
    let bucket2 = bucket.clone();
    let roots = tryfut!(
        tokio::task::spawn_blocking(move || {
            let mut conn = pool.acquire();
            do_get_roots(&mut conn, &bucket2, earliest_root)
        })
        .await
        .map_err(|_| crate::error::Error::Server("blocking task panicked"))
        .and_then(|r| r),
        StatusCode::INTERNAL_SERVER_ERROR,
        "do_get_roots failed"
    );
    ok_message(Some(roots))
}

fn do_get_roots(
    conn: &mut rusqlite::Connection,
    bucket: &str,
    earliest_root: Option<u64>,
) -> Result<String> {
    let mut stmt =
        conn.prepare("SELECT id, host, time, hash FROM roots WHERE bucket=? AND time >=?")?;

    let mut ans = "".to_string();
    for t in stmt.query_map(params![bucket, earliest_root.unwrap_or(0)], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
    })? {
        let t = t?;
        let id: i64 = t.0;
        let host: String = t.1;
        let time: i64 = t.2;
        let hash: String = t.3;
        if !ans.is_empty() {
            ans.push('\0');
            ans.push('\0');
        }
        ans.push_str(&format!("{id}\0{host}\0{time}\0{hash}"));
    }
    Ok(ans)
}

async fn handle_put_root(
    bucket: String,
    host: String,
    req: Request<Incoming>,
    state: Arc<State>,
) -> ResponseFuture {
    if let Err(res) = check_auth(&req, &state, AccessType::Put) {
        warn!("Unauthorized access for put root {bucket}");
        return res;
    }

    tryfut!(
        check_hash(bucket.as_ref()),
        StatusCode::BAD_REQUEST,
        "Bad bucket"
    );

    // Max hostname length per RFC 1035 is 253 characters.
    // Only allow alphanumeric characters, hyphens, and dots.
    if host.is_empty()
        || host.len() > 253
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return handle_error!(StatusCode::BAD_REQUEST, "Bad host name", "");
    }

    state.stat.put_root_count.inc();

    // The deletion sequence number the client's cache was synced to when it started. Older clients
    // do not send it.
    let synced: Option<i64> = match req.headers().get(DELETED_SEQ_HEADER) {
        Some(v) => Some(tryfut!(
            v.to_str().unwrap_or_default().parse(),
            StatusCode::BAD_REQUEST,
            "Bad sequence number"
        )),
        None => None,
    };

    let mut body = req.into_body();
    let mut v = Vec::new();
    while let Some(chunk) = body.frame().await {
        let chunk = match chunk?.into_data() {
            Ok(v) => v,
            Err(_) => continue,
        };
        v.extend_from_slice(&chunk);
        if v.len() > 1024 * 1024 * 10 {
            return handle_error!(StatusCode::BAD_REQUEST, "Content too long", "");
        }
    }

    let s = tryfut!(String::from_utf8(v), StatusCode::BAD_REQUEST, "Bad bucket");
    tryfut!(
        check_hash(s.as_ref()),
        StatusCode::BAD_REQUEST,
        "Bad bucket"
    );

    let bucket2 = bucket.clone();
    let host2 = host.clone();
    let inserted = tryfut!(
        locked(&state, move |state, conn, leases| {
            if leases.is_frozen(&bucket2, Instant::now()) {
                // Clients retry on this status
                return Ok(Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Bucket is frozen for maintenance",
                )));
            }
            let bucket_id = lookup_bucket(state, &bucket2);
            // The client may refer to chunks which have been deleted since it saw them
            if let Some(synced) = synced {
                let latest = match bucket_id {
                    Some(bucket_id) => do_delete_status(conn, bucket_id)?.0,
                    None => 0,
                };
                if latest != synced {
                    return Ok(Err((
                        StatusCode::CONFLICT,
                        "Chunks have been deleted since the backup started",
                    )));
                }
            }
            let stored = match bucket_id {
                Some(bucket_id) => chunk_is_stored(conn, &state.config, &bucket2, bucket_id, &s)?,
                None => false,
            };
            if !stored {
                return Ok(Err((
                    StatusCode::PRECONDITION_FAILED,
                    "The listing is not stored",
                )));
            }
            conn.execute(
                "INSERT INTO roots (bucket, host, time, hash) VALUES (?, ?, strftime('%s', 'now'), ?)",
                params![&bucket2, &host2, &s],
            )?;
            Ok(Ok(()))
        })
        .await,
        StatusCode::INTERNAL_SERVER_ERROR,
        "Insert failed",
    );
    if let Err((code, message)) = inserted {
        return handle_error!(code, message, bucket);
    }
    info!(
        "{}:{}: put root {}/{} success",
        file!(),
        line!(),
        bucket,
        host
    );
    ok_message(None)
}

async fn handle_delete_root(
    bucket: String,
    root: String,
    req: Request<Incoming>,
    state: Arc<State>,
) -> ResponseFuture {
    if let Err(res) = check_auth(&req, &state, AccessType::Delete) {
        warn!("Unauthorized access for delete root {bucket}");
        return res;
    }
    tryfut!(
        check_hash(bucket.as_ref()),
        StatusCode::BAD_REQUEST,
        "Bad bucket"
    );

    state.stat.delete_root_count.inc();

    let token = lease_token(&req);
    let bucket2 = bucket.clone();
    let root2 = root.clone();
    let rows = tryfut!(
        locked(&state, move |_, conn, leases| {
            if !leases.holds(&bucket2, &token, Instant::now()) {
                return Ok(Err(NO_LEASE));
            }
            Ok(Ok(conn.execute(
                "DELETE FROM roots WHERE bucket=? AND id=?",
                params![bucket2, root2],
            )?))
        })
        .await,
        StatusCode::INTERNAL_SERVER_ERROR,
        "Query failed"
    );
    let rows = match rows {
        Ok(rows) => rows,
        Err((code, message)) => return handle_error!(code, message, bucket),
    };
    match rows {
        0 => handle_error!(StatusCode::NOT_FOUND, "Not found", ""),
        _ => {
            info!(
                "{}:{}: delete root {}/{} success",
                file!(),
                line!(),
                bucket,
                root
            );
            ok_message(None)
        }
    }
}

/// The header carrying the token of a maintenance lease
const LEASE_HEADER: &str = "X-Mbackup-Lease";

/// The header of a new root carrying the deletion sequence number the client is synced to
const DELETED_SEQ_HEADER: &str = "X-Mbackup-Deleted-Seq";

/// The status and message to reject a request with
type Rejection = (StatusCode, &'static str);

const NO_LEASE: Rejection = (StatusCode::LOCKED, "Maintenance lease required");
const NOT_FROZEN: Rejection = (StatusCode::LOCKED, "Maintenance lease and freeze required");

fn lease_token(req: &Request<Incoming>) -> String {
    req.headers()
        .get(LEASE_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

/// Run `f` on a blocking thread with the writer connection locked. Everything which changes
/// leases, or depends on them, goes through this, so it cannot interleave with the writes the
/// leases protect.
async fn locked<T: Send + 'static>(
    state: &Arc<State>,
    f: impl FnOnce(&State, &mut rusqlite::Connection, &mut Leases) -> Result<T> + Send + 'static,
) -> Result<T> {
    let state = Arc::clone(state);
    tokio::task::spawn_blocking(move || {
        let mut conn = state.conn.lock().unwrap();
        let mut leases = state.leases.lock().unwrap();
        f(&state, &mut conn, &mut leases)
    })
    .await
    .map_err(|_| Error::Server("blocking task panicked"))
    .and_then(|r| r)
}

/// Check that a chunk is known and that its data is present
fn chunk_is_stored(
    conn: &rusqlite::Connection,
    config: &Config,
    bucket: &str,
    bucket_id: i64,
    hash: &str,
) -> Result<bool> {
    let row: Option<(i64, Option<bool>)> = conn
        .query_row(
            "SELECT size, has_content FROM chunks WHERE bucket=? AND hash=? LIMIT 1",
            params![bucket_id, hash],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    Ok(match row {
        None => false,
        Some((_, Some(true))) => true,
        Some((size, _)) => std::fs::metadata(chunk_path(&config.data_dir, bucket, hash))
            .is_ok_and(|md| md.len() == size as u64),
    })
}

/// Point the root `id` at the listing `new`, provided it still points at `old`
fn do_swap_root(
    state: &State,
    conn: &mut rusqlite::Connection,
    bucket: &str,
    id: i64,
    old: &str,
    new: &str,
) -> Result<std::result::Result<(), Rejection>> {
    let current: Option<String> = conn
        .query_row(
            "SELECT hash FROM roots WHERE bucket=? AND id=?",
            params![bucket, id],
            |row| row.get(0),
        )
        .optional()?;
    let Some(current) = current else {
        return Ok(Err((StatusCode::NOT_FOUND, "No such root")));
    };
    // A retry of a swap which already happened
    if current == new {
        return Ok(Ok(()));
    }
    if current != old {
        return Ok(Err((StatusCode::CONFLICT, "Root has changed")));
    }
    let stored = match lookup_bucket(state, bucket) {
        Some(bucket_id) => chunk_is_stored(conn, &state.config, bucket, bucket_id, new)?,
        None => false,
    };
    if !stored {
        return Ok(Err((
            StatusCode::PRECONDITION_FAILED,
            "New listing is not stored",
        )));
    }
    // The old data may be deleted right after this, so it must survive a power failure
    conn.pragma_update(None, "synchronous", "FULL")?;
    let updated = conn.execute("UPDATE roots SET hash=? WHERE id=?", params![new, id]);
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    updated?;
    Ok(Ok(()))
}

async fn handle_swap_root(
    bucket: String,
    root: String,
    req: Request<Incoming>,
    state: Arc<State>,
) -> ResponseFuture {
    if let Err(res) = check_auth(&req, &state, AccessType::Delete) {
        warn!("Unauthorized access for swap root {bucket}");
        return res;
    }
    tryfut!(
        check_hash(bucket.as_ref()),
        StatusCode::BAD_REQUEST,
        "Bad bucket"
    );
    let id: i64 = tryfut!(root.parse(), StatusCode::BAD_REQUEST, "Bad root");
    let token = lease_token(&req);

    let mut body = req.into_body();
    let mut v = Vec::new();
    while let Some(frame) = body.frame().await {
        let chunk = match frame?.into_data() {
            Ok(v) => v,
            Err(_) => continue,
        };
        v.extend_from_slice(&chunk);
        if v.len() > 1024 {
            return handle_error!(StatusCode::BAD_REQUEST, "Content too long", "");
        }
    }
    let s = tryfut!(String::from_utf8(v), StatusCode::BAD_REQUEST, "Bad body");
    let Some((old, new)) = s.split_once('\0') else {
        return handle_error!(StatusCode::BAD_REQUEST, "Bad body", "");
    };
    tryfut!(check_hash(old), StatusCode::BAD_REQUEST, "Bad old hash");
    tryfut!(check_hash(new), StatusCode::BAD_REQUEST, "Bad new hash");

    let (old, new) = (old.to_string(), new.to_string());
    let bucket2 = bucket.clone();
    let swapped = tryfut!(
        locked(&state, move |state, conn, leases| {
            if !leases.holds(&bucket2, &token, Instant::now()) {
                return Ok(Err(NO_LEASE));
            }
            // A prune may be about to delete chunks only the new listing refers to
            if leases.is_frozen(&bucket2, Instant::now()) {
                return Ok(Err((StatusCode::CONFLICT, "Bucket is being pruned")));
            }
            do_swap_root(state, conn, &bucket2, id, &old, &new)
        })
        .await,
        StatusCode::INTERNAL_SERVER_ERROR,
        "Swap failed"
    );
    if let Err((code, message)) = swapped {
        return handle_error!(code, message, bucket);
    }
    info!(
        "{}:{}: swap root {}/{} to {} success",
        file!(),
        line!(),
        bucket,
        id,
        s.replace('\0', " -> ")
    );
    ok_message(None)
}

/// Acquire, renew, release or freeze the maintenance lease of a bucket
async fn handle_lease(
    bucket: String,
    freeze: bool,
    req: Request<Incoming>,
    state: Arc<State>,
) -> ResponseFuture {
    if let Err(res) = check_auth(&req, &state, AccessType::Delete) {
        warn!("Unauthorized access for maintenance {bucket}");
        return res;
    }
    tryfut!(
        check_hash(bucket.as_ref()),
        StatusCode::BAD_REQUEST,
        "Bad bucket"
    );
    let method = req.method().clone();
    let mut token = lease_token(&req);
    if method == Method::POST && !freeze {
        let mut random = [0u8; 32];
        tryfut!(
            SysRng.try_fill_bytes(&mut random),
            StatusCode::INTERNAL_SERVER_ERROR,
            "Random failed"
        );
        token = hex::encode(random);
    }

    let bucket2 = bucket.clone();
    let result = tryfut!(
        locked(&state, move |_, _, leases| {
            let now = Instant::now();
            let ok = match (&method, freeze) {
                (&Method::POST, false) => {
                    return Ok(if leases.acquire(&bucket2, &token, now) {
                        Ok(token)
                    } else {
                        Err((StatusCode::CONFLICT, "Lease is held by someone else"))
                    });
                }
                (&Method::PUT, false) => leases.renew(&bucket2, &token, now),
                (&Method::DELETE, false) => leases.release(&bucket2, &token, now),
                (&Method::POST, true) => {
                    if leases.holds(&bucket2, &token, now) && leases.is_frozen(&bucket2, now) {
                        return Ok(Err((StatusCode::CONFLICT, "Already frozen")));
                    }
                    leases.freeze(&bucket2, &token, now)
                }
                (&Method::PUT, true) => leases.renew_freeze(&bucket2, &token, now),
                (&Method::DELETE, true) => leases.unfreeze(&bucket2, &token, now),
                _ => return Ok(Err((StatusCode::NOT_FOUND, "Not found"))),
            };
            Ok(if ok { Ok(String::new()) } else { Err(NO_LEASE) })
        })
        .await,
        StatusCode::INTERNAL_SERVER_ERROR,
        "Lease operation failed"
    );
    match result {
        Ok(body) => ok_message(Some(body)),
        Err((code, message)) => handle_error!(code, message, bucket),
    }
}

/// Delete large chunk files which have no row in the DB, and old temp files. Such files are left
/// behind if the server dies, or a file cannot be removed, at the wrong moment. Returns the
/// number of files removed.
fn remove_orphans(state: &State, bucket: &str) -> Result<usize> {
    let entries = |path: &str| -> Result<Vec<std::fs::DirEntry>> {
        match std::fs::read_dir(path) {
            Ok(dir) => dir
                .collect::<std::io::Result<Vec<_>>>()
                .map_err(|_| Error::Server("Unable to list folder")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(_) => Err(Error::Server("Unable to list folder")),
        }
    };
    let remove = |path: std::path::PathBuf| -> Result<usize> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(1),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(_) => Err(Error::Server("Delete failed")),
        }
    };

    let mut removed = 0;
    if let Some(bucket_id) = lookup_bucket(state, bucket) {
        for prefix in 0..=255u8 {
            let prefix = format!("{prefix:02x}");
            // Locked, as files are moved into place before their rows are inserted
            let mut conn = state.conn.lock().unwrap();
            for entry in entries(&format!(
                "{}/data/{}/{}",
                state.config.data_dir, bucket, prefix
            ))? {
                let hash = format!("{}{}", prefix, entry.file_name().to_string_lossy());
                if check_hash(&hash).is_ok() && !do_check_chunk_exists(&mut conn, bucket_id, &hash)?
                {
                    removed += remove(entry.path())?;
                }
            }
        }
    }

    for entry in entries(&format!("{}/data/upload/{}", state.config.data_dir, bucket))? {
        // Recent files may belong to uploads in progress
        let old = entry
            .metadata()
            .and_then(|md| md.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > Duration::from_secs(24 * 60 * 60));
        if old {
            removed += remove(entry.path())?;
        }
    }
    Ok(removed)
}

/// Make earlier deletes effective on disk
async fn handle_cleanup(
    bucket: String,
    req: Request<Incoming>,
    state: Arc<State>,
) -> ResponseFuture {
    if let Err(res) = check_auth(&req, &state, AccessType::Delete) {
        warn!("Unauthorized access for cleanup {bucket}");
        return res;
    }
    tryfut!(
        check_hash(bucket.as_ref()),
        StatusCode::BAD_REQUEST,
        "Bad bucket"
    );
    let token = lease_token(&req);
    let bucket2 = bucket.clone();
    let held = tryfut!(
        locked(&state, move |_, _, leases| {
            Ok(leases.holds(&bucket2, &token, Instant::now()))
        })
        .await,
        StatusCode::INTERNAL_SERVER_ERROR,
        "Lease check failed"
    );
    if !held {
        return handle_error!(NO_LEASE.0, NO_LEASE.1, bucket);
    }

    let state2 = Arc::clone(&state);
    let bucket2 = bucket.clone();
    let (removed, busy) = tryfut!(
        tokio::task::spawn_blocking(move || -> Result<(usize, bool)> {
            let removed = remove_orphans(&state2, &bucket2)?;
            // Deleted content is also present in the WAL until it has been truncated
            let busy: i64 = state2.conn.lock().unwrap().query_row(
                "PRAGMA wal_checkpoint(TRUNCATE)",
                [],
                |row| row.get(0),
            )?;
            Ok((removed, busy != 0))
        })
        .await
        .map_err(|_| Error::Server("blocking task panicked"))
        .and_then(|r| r),
        StatusCode::INTERNAL_SERVER_ERROR,
        "Cleanup failed"
    );
    info!(
        "{}:{}: cleanup {} removed {} orphaned files",
        file!(),
        line!(),
        bucket,
        removed
    );
    if busy {
        warn!("Unable to truncate the WAL as the database is busy");
    }
    ok_message(Some(format!("{removed} {}", u8::from(busy))))
}

async fn handle_get_metrics(req: Request<Incoming>, state: Arc<State>) -> ResponseFuture {
    let token = match &state.config.metrics_token {
        Some(t) => t,
        None => {
            return handle_error!(
                StatusCode::FORBIDDEN,
                "Forbidden",
                "Metrics token not configured"
            );
        }
    };

    // Accept the token either as a Bearer token in the Authorization header
    // (preferred, avoids the token appearing in logs) or as a query parameter
    // (legacy). Both paths use constant-time comparison.
    let bearer = req
        .headers()
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));

    let provided: Option<&str> = bearer.or_else(|| req.uri().query());

    let authorized = provided
        .map(|p| bool::from(p.as_bytes().ct_eq(token.as_bytes())))
        .unwrap_or(false);

    if !authorized {
        return handle_error!(StatusCode::FORBIDDEN, "Forbidden", "Missing metrics token");
    }

    let mut ans = String::new();
    let s = &state.stat;
    for (counter, name) in [
        (&s.put_chunk_already_there, "put_chunk_already_there_total"),
        (&s.put_chunk_small, "put_chunk_small_total"),
        (&s.put_chunk_large, "put_chunk_large_total"),
        (&s.put_chunk_bytes, "put_chunk_bytes_bytes"),
        (&s.get_chunk_head_missing, "get_chunk_head_missing_total"),
        (&s.get_chunk_head_found, "get_chunk_head_found_total"),
        (&s.get_chunk_missing, "get_chunk_missing_total"),
        (&s.get_chunk_small, "get_chunk_small_total"),
        (&s.get_chunk_large, "get_chunk_large_total"),
        (&s.get_chunk_bytes, "get_chunk_bytes_bytes"),
        (&s.delete_root_count, "delete_root_count_total"),
        (&s.put_root_count, "put_root_count_total"),
        (&s.get_roots_count, "get_roots_count_total"),
        (&s.get_status_count, "get_status_count_total"),
        (&s.delete_status_count, "delete_status_count_total"),
        (&s.get_deleted_count, "get_deleted_count_total"),
        (&s.get_deleted_entries, "get_deleted_entries_total"),
        (&s.list_chunks_count, "list_chunks_count_total"),
        (&s.list_chunks_entries, "list_chunks_entries_total"),
        (&s.delete_chunks_count, "delete_chunks_count_total"),
        (&s.chunks_deleted, "chunks_deleted_total"),
        (&s.delete_chunk_count, "delete_chunk_count_total"),
        (&s.has_chunks_count, "has_chunks_count_total"),
        (&s.put_chunks_count, "put_chunks_count_total"),
    ]
    .iter()
    {
        writeln!(
            ans,
            "# TYPE merkelbackup_{} counter\nmerkelbackup_{} {}\n",
            name,
            name,
            counter.read()
        )
        .unwrap();
    }

    writeln!(ans, "# TYPE merkelbackup_rows_count gauge",).unwrap();

    // Note that SELECT COUNT(...) always does a full table scan in SQLite3
    // so we use the max id instead, which is faster. See also:
    // https://stackoverflow.com/q/8988915/sqlite-count-slow-on-big-tables
    let pool = Arc::clone(&state.read_pool);
    let (roots_max_id, chunks_max_id, deletes_count, deleted_max_id): (i64, i64, i64, i64) = tryfut!(
        tokio::task::spawn_blocking(move || -> crate::error::Result<(i64, i64, i64, i64)> {
            let conn = pool.acquire();
            let roots_max_id: i64 = conn
                .query_row("SELECT MAX(`id`) FROM roots LIMIT 1", [], |row| {
                    row.get::<_, Option<i64>>(0)
                })?
                .unwrap_or(0);
            let chunks_max_id: i64 = conn
                .query_row("SELECT MAX(`id`) FROM chunks LIMIT 1", [], |row| {
                    row.get::<_, Option<i64>>(0)
                })?
                .unwrap_or(0);
            // `deletes` has no id column, but it's a tiny table,
            // so use a full table scan with COUNT(*).
            let deletes_count: i64 =
                conn.query_row("SELECT COUNT(*) FROM deletes LIMIT 1", [], |row| row.get(0))?;
            let deleted_max_id: i64 = conn
                .query_row("SELECT MAX(`id`) FROM deleted LIMIT 1", [], |row| {
                    row.get::<_, Option<i64>>(0)
                })?
                .unwrap_or(0);
            Ok((roots_max_id, chunks_max_id, deletes_count, deleted_max_id))
        })
        .await
        .map_err(|_| crate::error::Error::Server("blocking task panicked"))
        .and_then(|r| r),
        StatusCode::INTERNAL_SERVER_ERROR,
        "Select failed"
    );

    write!(
        ans,
        "merkelbackup_rows_count{{merkelbackup_table=\"roots\"}} {roots_max_id}\n\
        merkelbackup_rows_count{{merkelbackup_table=\"chunks\"}} {chunks_max_id}\n\
        merkelbackup_rows_count{{merkelbackup_table=\"deletes\"}} {deletes_count}\n\
        merkelbackup_rows_count{{merkelbackup_table=\"deleted\"}} {deleted_max_id}\n\n",
    )
    .unwrap();

    for (name, time) in [
        ("start", &s.start_time),
        ("current", &std::time::SystemTime::now()),
    ]
    .iter()
    {
        write!(
            ans,
            "# TYPE merkelbackup_{}_time_seconds counter\nmerkelbackup_{}_time_seconds {}\n\n",
            name,
            name,
            time.duration_since(std::time::SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs_f64()
        )
        .unwrap();
    }

    ok_message(Some(ans))
}

pub async fn backup_serve(req: Request<Incoming>, state: Arc<State>) -> ResponseFuture {
    let path: Vec<String> = req
        .uri()
        .path()
        .split('/')
        .map(std::string::ToString::to_string)
        .collect();
    if req.method() == Method::GET && path.len() == 3 && path[1] == "status" {
        handle_get_status(path[2].clone(), req, state).await
    } else if req.method() == Method::GET && path.len() == 3 && path[1] == "delete-status" {
        handle_delete_status(path[2].clone(), req, state).await
    } else if req.method() == Method::GET && path.len() == 3 && path[1] == "deleted" {
        handle_get_deleted(path[2].clone(), req, state).await
    } else if req.method() == Method::GET && path.len() == 4 && path[1] == "chunks" {
        handle_get_chunk(path[2].clone(), path[3].clone(), req, state, false).await
    } else if req.method() == Method::PUT && path.len() == 4 && path[1] == "chunks" {
        handle_put_chunk(path[2].clone(), path[3].clone(), req, state).await
    } else if req.method() == Method::PUT && path.len() == 3 && path[1] == "chunks" {
        handle_put_chunks(path[2].clone(), req, state).await
    } else if req.method() == Method::POST && path.len() == 3 && path[1] == "chunks" {
        handle_has_chunks(path[2].clone(), req, state).await
    } else if req.method() == Method::DELETE && path.len() == 3 && path[1] == "chunks" {
        handle_delete_chunks(path[2].clone(), req, state).await
    } else if req.method() == Method::DELETE && path.len() == 4 && path[1] == "chunks" {
        handle_delete_chunk(path[2].clone(), path[3].clone(), req, state).await
    } else if req.method() == Method::HEAD && path.len() == 4 && path[1] == "chunks" {
        handle_get_chunk(path[2].clone(), path[3].clone(), req, state, true).await
    } else if req.method() == Method::GET && path.len() == 3 && path[1] == "chunks" {
        handle_list_chunks(path[2].clone(), req, state).await
    } else if req.method() == Method::GET && path.len() == 3 && path[1] == "roots" {
        handle_get_roots(path[2].clone(), req, state).await
    } else if req.method() == Method::PUT && path.len() == 4 && path[1] == "roots" {
        handle_put_root(path[2].clone(), path[3].clone(), req, state).await
    } else if req.method() == Method::DELETE && path.len() == 4 && path[1] == "roots" {
        handle_delete_root(path[2].clone(), path[3].clone(), req, state).await
    } else if req.method() == Method::POST && path.len() == 4 && path[1] == "roots" {
        handle_swap_root(path[2].clone(), path[3].clone(), req, state).await
    } else if path.len() == 3 && path[1] == "maintenance" {
        handle_lease(path[2].clone(), false, req, state).await
    } else if path.len() == 4 && path[1] == "maintenance" && path[3] == "freeze" {
        handle_lease(path[2].clone(), true, req, state).await
    } else if req.method() == Method::POST
        && path.len() == 4
        && path[1] == "maintenance"
        && path[3] == "cleanup"
    {
        handle_cleanup(path[2].clone(), req, state).await
    } else if req.method() == Method::GET && path.len() == 2 && path[1] == "metrics" {
        handle_get_metrics(req, state).await
    } else {
        handle_error!(StatusCode::NOT_FOUND, "Not found", req.uri())
    }
}
