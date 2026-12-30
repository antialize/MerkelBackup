//! The commands which let a script rewrite old roots, for instance to erase personal data.
//! See "Removing data from old backups" in README.md.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::time::Duration;

use abi_stable::std_types::RResult::{RErr, ROk};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use log::{error, info, warn};
use merkel_backup_plugin::{ParsedEnt, PluginBox};
use rand::TryRng;
use rand::rngs::SysRng;
use reqwest::blocking::Client;
use serde::Deserialize;
use serde_json::json;

use crate::backup::CHUNK_SIZE;
use crate::cache::Cache;
use crate::lease::Lease;
use crate::shared::{Config, EType, Error, Secrets, check_response, retry};
use crate::visit::{ParsedEntry, Size, get_chunk_cached, parse_entry, roots};

/// The preset used for listings, the same as when backing up
const LZMA_PRESET: u32 = 7;

type ChunkId = [u8; 32];

/// Call `handle` for every row of a compressed listing, without holding it all uncompressed
fn for_each_row(
    compressed: &[u8],
    mut handle: impl FnMut(&str) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut reader = BufReader::new(lzma::LzmaReader::new_decompressor(compressed)?);
    let mut row = Vec::new();
    loop {
        let end = reader.read_until(0, &mut row)? == 0;
        // Rows are separated by two NUL characters, fields within them by one
        let separated = row.ends_with(b"\0\0");
        if separated {
            row.truncate(row.len() - 2);
        }
        if end || separated {
            if !row.is_empty() {
                handle(std::str::from_utf8(&row).map_err(|_| Error::Msg("Listing is not utf-8"))?)?;
            }
            row.clear();
        }
        if end {
            return Ok(());
        }
    }
}

/// Add the chunks of a comma separated list to `chunks`
fn add_chunks(chunks: &mut HashSet<ChunkId>, list: &str) -> Result<(), Error> {
    for hash in list.split(',') {
        if hash.is_empty() || hash == "empty" {
            continue;
        }
        let mut id = ChunkId::default();
        hex::decode_to_slice(hash, &mut id).map_err(|_| Error::InvalidHash())?;
        chunks.insert(id);
    }
    Ok(())
}

/// The chunks referenced by a listing
fn referenced_chunks(
    compressed: &[u8],
    plugins: &mut [PluginBox],
) -> Result<HashSet<ChunkId>, Error> {
    let mut chunks = HashSet::new();
    for_each_row(compressed, |row| {
        match parse_entry(row, plugins)? {
            ParsedEntry::None => (),
            ParsedEntry::Normal(ent) => {
                if ent.etype == EType::File {
                    for hash in &ent.chunks {
                        add_chunks(&mut chunks, hash)?;
                    }
                }
            }
            ParsedEntry::Plugin { plugin, line, .. } => {
                let ent = plugin
                    .parse_ent(line.into())
                    .into_result()
                    .map_err(Error::Plugin)?;
                add_chunks(&mut chunks, ent.chunks.as_str())?;
            }
        }
        Ok(())
    })?;
    Ok(chunks)
}

#[derive(Debug)]
enum Change {
    Remove,
    Content { chunks: Vec<String>, size: u64 },
}

/// Changes indexed by plugin, if it is a plugin entry, and path
type Changes = HashMap<(Option<String>, String), Change>;

fn plugin_id(plugin: &PluginBox) -> String {
    format!("{}/{}", plugin.plugin(), plugin.name())
}

/// Paths are compared without trailing slashes
fn normalize(path: &str) -> &str {
    match path.trim_end_matches('/') {
        "" => "/",
        path => path,
    }
}

/// Read one JSON encoded change per line
fn parse_changes(input: &str) -> Result<Changes, Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Line {
        path: String,
        plugin: Option<String>,
        #[serde(default)]
        remove: bool,
        chunks: Option<Vec<String>>,
        size: Option<u64>,
    }

    let mut changes = Changes::new();
    for text in input.lines().filter(|l| !l.trim().is_empty()) {
        let line: Line = serde_json::from_str(text)?;
        let change = match (line.remove, line.chunks, line.size) {
            (true, None, None) => Change::Remove,
            (false, Some(chunks), Some(size)) => {
                let is_hash =
                    |c: &String| c.len() == 64 && c.bytes().all(|b| b.is_ascii_hexdigit());
                let empty = size == 0 && chunks.len() == 1 && chunks[0] == "empty";
                if !empty && (size == 0 || chunks.is_empty() || !chunks.iter().all(is_hash)) {
                    return Err(Error::Text(format!("Bad chunk list for {}", line.path)));
                }
                Change::Content { chunks, size }
            }
            _ => {
                return Err(Error::Text(format!(
                    "Change of {} must either remove it or give both chunks and size",
                    line.path
                )));
            }
        };
        let path = if line.plugin.is_some() {
            line.path
        } else {
            normalize(&line.path).to_string()
        };
        if changes
            .insert((line.plugin, path.clone()), change)
            .is_some()
        {
            return Err(Error::Text(format!("{path} is changed twice")));
        }
    }
    Ok(changes)
}

struct Edited {
    /// The new listing, compressed
    listing: Vec<u8>,
    /// The chunks referenced by the new listing
    chunks: HashSet<ChunkId>,
    /// Those of `chunks` which the changes brought in
    added: HashSet<ChunkId>,
}

/// Apply changes to a compressed listing. Rows which are not changed are copied as they are.
fn edit_listing(
    compressed: &[u8],
    changes: &Changes,
    plugins: &mut [PluginBox],
) -> Result<Edited, Error> {
    let mut writer = lzma::LzmaWriter::new_compressor(Vec::new(), LZMA_PRESET)?;
    let mut chunks = HashSet::new();
    let mut added = HashSet::new();
    let mut matched = HashSet::new();
    let mut first = true;
    let mut write = |row: &str| -> Result<(), Error> {
        if !first {
            writer.write_all(b"\0\0")?;
        }
        first = false;
        writer.write_all(row.as_bytes())?;
        Ok(())
    };

    for_each_row(compressed, |row| {
        match parse_entry(row, plugins)? {
            ParsedEntry::None => Ok(()),
            ParsedEntry::Plugin { plugin, line, .. } => {
                let ent = plugin
                    .parse_ent(line.into())
                    .into_result()
                    .map_err(Error::Plugin)?;
                let key = (Some(plugin_id(plugin)), ent.name.to_string());
                let change = changes.get_key_value(&key);
                if let Some((key, _)) = change {
                    matched.insert(key);
                }
                match change {
                    Some((_, Change::Remove)) => Ok(()),
                    None => {
                        add_chunks(&mut chunks, ent.chunks.as_str())?;
                        write(row)
                    }
                    Some((_, Change::Content { chunks: new, size })) => {
                        let new = new.join(",");
                        let size =
                            i64::try_from(*size).map_err(|_| Error::Msg("Size too large"))?;
                        let line = plugin
                            .rewrite_ent(line.into(), new.as_str().into(), size)
                            .into_result()
                            .map_err(Error::Plugin)?;
                        let check = plugin
                            .parse_ent(line.as_str().into())
                            .into_result()
                            .map_err(Error::Plugin)?;
                        let row = format!("@{}\0{}\0{}", plugin.plugin(), plugin.name(), line);
                        if check.chunks.as_str() != new
                            || check.size != size
                            || check.name != ent.name
                            || row.contains("\0\0")
                            || row.ends_with('\0')
                        {
                            return Err(Error::Text(format!(
                                "Plugin {} did not rewrite {} correctly",
                                plugin_id(plugin),
                                ent.name
                            )));
                        }
                        add_chunks(&mut added, &new)?;
                        write(&row)
                    }
                }
            }
            ParsedEntry::Normal(ent) => {
                let mut fields: Vec<&str> = row.split('\0').collect();
                let path = normalize(fields[0]);
                let change = changes.get_key_value(&(None, path.to_string()));
                if let Some((key, _)) = change {
                    matched.insert(key);
                }
                // Removing a folder removes everything below it
                let below_removed = path.match_indices('/').any(|(i, _)| {
                    let parent = normalize(&path[..i]);
                    parent != path
                        && matches!(
                            changes.get(&(None, parent.to_string())),
                            Some(Change::Remove)
                        )
                });
                match change {
                    Some((_, Change::Content { .. })) if below_removed => {
                        Err(Error::Text(format!("{path} is both changed and removed")))
                    }
                    _ if below_removed => Ok(()),
                    Some((_, Change::Remove)) => Ok(()),
                    None => {
                        if ent.etype == EType::File {
                            add_chunks(&mut chunks, fields[3])?;
                        }
                        write(row)
                    }
                    Some((_, Change::Content { chunks: new, size })) => {
                        if ent.etype != EType::File {
                            return Err(Error::Text(format!("{path} is not a file")));
                        }
                        let size = size.to_string();
                        let new = new.join(",");
                        fields[2] = &size;
                        fields[3] = &new;
                        add_chunks(&mut added, &new)?;
                        write(&fields.join("\0"))
                    }
                }
            }
        }
    })?;

    let missing: Vec<&str> = changes
        .keys()
        .filter(|k| !matched.contains(k))
        .map(|k| k.1.as_str())
        .collect();
    if !missing.is_empty() {
        return Err(Error::Text(format!(
            "Not found in the root: {}",
            missing.join(", ")
        )));
    }
    chunks.extend(&added);
    Ok(Edited {
        listing: writer.finish()?,
        chunks,
        added,
    })
}

fn http_client() -> Result<Client, Error> {
    Ok(Client::builder()
        .timeout(Duration::from_secs(10 * 60))
        .build()?)
}

/// The subset of `chunks` which the server does not have
fn missing_chunks<'a>(
    client: &Client,
    config: &Config,
    secrets: &Secrets,
    chunks: &[&'a str],
) -> Result<Vec<&'a str>, Error> {
    let url = format!("{}/chunks/{}", config.server, hex::encode(secrets.bucket));
    let mut missing = Vec::new();
    // Limited by the number of parameters the server can query for at once
    for batch in chunks.chunks(900) {
        let body = batch.join("\0");
        let found = check_response(&mut || {
            client
                .post(&url)
                .basic_auth(&config.user, Some(&config.password))
                .body(body.clone())
                .send()
        })?
        .text()?;
        let found: HashSet<&str> = found.split('\0').collect();
        missing.extend(batch.iter().filter(|c| !found.contains(*c)));
    }
    Ok(missing)
}

/// Store a chunk, unless the server already has it, and return its hash
fn upload(
    client: &Client,
    config: &Config,
    secrets: &Secrets,
    content: &[u8],
) -> Result<String, Error> {
    let hash = secrets.chunk_hash(content);
    if missing_chunks(client, config, secrets, &[&hash])?.is_empty() {
        return Ok(hash);
    }
    let mut crypted = vec![0u8; content.len() + 12];
    SysRng.try_fill_bytes(&mut crypted[..12])?;
    let nonce: [u8; 12] = crypted[..12].try_into().unwrap();
    chacha20::ChaCha20::new(&secrets.key.into(), &nonce.into())
        .apply_keystream_b2b(content, &mut crypted[12..]);
    let url = format!(
        "{}/chunks/{}/{}",
        config.server,
        hex::encode(secrets.bucket),
        hash
    );
    let res = retry(&mut || {
        client
            .put(&url)
            .basic_auth(&config.user, Some(&config.password))
            .body(crypted.clone())
            .send()
    })?;
    match res.status() {
        reqwest::StatusCode::OK | reqwest::StatusCode::CONFLICT => Ok(hash),
        code => Err(Error::HttpStatus(code)),
    }
}

/// List the entries of a root
pub fn list_root(
    root: &str,
    json: bool,
    patterns: &[String],
    config: Config,
    secrets: Secrets,
    plugins: &mut [PluginBox],
) -> Result<(), Error> {
    let patterns: Vec<glob::Pattern> = patterns
        .iter()
        .map(|p| glob::Pattern::new(p))
        .collect::<Result<_, _>>()?;
    let options = glob::MatchOptions {
        require_literal_separator: true,
        ..Default::default()
    };
    let matches =
        |path: &str| patterns.is_empty() || patterns.iter().any(|p| p.matches_with(path, options));

    let client = http_client()?;
    let mut listing_client = http_client()?;
    let mut cache = Cache::from_config(&config)?;
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    if !json {
        info!("{:4} {:<70} {:>10}", "Type", "Path", "Size",);
    }
    let mut found = false;
    let mut bad_rows = false;
    for root in roots(&config, &secrets, &client, Some(root))?.iter() {
        let root = root?;
        found = true;
        let listing = get_chunk_cached(
            &mut listing_client,
            &config,
            &secrets,
            cache.as_mut(),
            root.hash,
        )
        .inspect_err(|_| error!("Unable to read the listing of root {}", root.id))?;
        for_each_row(&listing, |row| {
            let value = match parse_entry(row, plugins) {
                Ok(ParsedEntry::None) => return Ok(()),
                Ok(ParsedEntry::Plugin { plugin, line, .. }) => {
                    match plugin.parse_ent(line.into()) {
                        ROk(ParsedEnt {
                            etype,
                            name,
                            chunks,
                            size,
                        }) => {
                            if !matches(&name) {
                                return Ok(());
                            }
                            let chunks: Vec<&str> = chunks
                                .as_str()
                                .split(',')
                                .filter(|c| !c.is_empty())
                                .collect();
                            if !json {
                                let size = Size::from(size as u64);
                                info!("{:4} {:<70} {:>10}", etype, name, size);
                                return Ok(());
                            }
                            json!({
                                "path": name.as_ref(),
                                "type": etype.as_str(),
                                "size": size,
                                "chunks": chunks,
                                "plugin": plugin_id(plugin),
                            })
                        }
                        RErr(e) => {
                            error!("Bad row '{row}`: {e:?}");
                            bad_rows = true;
                            return Ok(());
                        }
                    }
                }
                Ok(ParsedEntry::Normal(ent)) => {
                    let path = ent.path.to_str().ok_or(Error::Msg("Bad path"))?;
                    if !matches(path) {
                        return Ok(());
                    }
                    if !json {
                        info!(
                            "{:4} {:<70} {:>10}",
                            ent.etype.to_string(),
                            path,
                            Size::from(ent.size)
                        );
                        return Ok(());
                    }
                    let mut value = json!({
                        "path": path,
                        "type": ent.etype.to_string(),
                        "size": ent.size,
                        "chunks": [],
                    });
                    match ent.etype {
                        EType::File => value["chunks"] = json!(ent.chunks),
                        EType::Link => value["target"] = json!(ent.chunks.join(",")),
                        EType::Root | EType::Dir => (),
                    }
                    value
                }
                Err(e) => {
                    error!("Bad row '{row}`: {e:?}");
                    bad_rows = true;
                    return Ok(());
                }
            };
            writeln!(out, "{value}")?;
            Ok(())
        })?;
    }
    if !found {
        return Err(Error::Msg("Root not found"));
    }
    if bad_rows {
        return Err(Error::Msg("Some entries could not be read"));
    }
    Ok(())
}

/// Write the content of the chunks listed as a JSON array on stdin to stdout
pub fn get(config: Config, secrets: Secrets) -> Result<(), Error> {
    let chunks: Vec<String> = serde_json::from_reader(std::io::stdin().lock())?;
    let mut client = http_client()?;
    let mut cache = Cache::from_config(&config)?;
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for hash in chunks {
        if hash != "empty" {
            // Also ensures that the hash is safe to put in an url
            add_chunks(&mut HashSet::new(), &hash)?;
        }
        let content = get_chunk_cached(&mut client, &config, &secrets, cache.as_mut(), &hash)?;
        out.write_all(&content)?;
    }
    out.flush()?;
    Ok(())
}

/// Store the content of stdin, and print the resulting chunk list and size
pub fn put(config: Config, secrets: Secrets) -> Result<(), Error> {
    let client = http_client()?;
    let mut input = std::io::stdin().lock();
    let mut buffer = Vec::new();
    let mut chunks = Vec::new();
    let mut size = 0;
    loop {
        buffer.clear();
        (&mut input).take(CHUNK_SIZE).read_to_end(&mut buffer)?;
        if buffer.is_empty() {
            break;
        }
        chunks.push(upload(&client, &config, &secrets, &buffer)?);
        size += buffer.len() as u64;
    }
    if chunks.is_empty() {
        chunks.push("empty".to_string());
    }
    writeln!(
        std::io::stdout(),
        "{}",
        json!({"chunks": chunks, "size": size})
    )?;
    Ok(())
}

fn root_hash(
    client: &Client,
    config: &Config,
    secrets: &Secrets,
    id: u64,
) -> Result<String, Error> {
    for root in roots(config, secrets, client, None)?.iter() {
        let root = root?;
        if root.id == id {
            return Ok(root.hash.to_string());
        }
    }
    Err(Error::Msg("Root not found"))
}

/// Point a root at another listing, once we know the listing and the `required` chunks are stored.
/// Other missing `chunks` are only warned about, they must be ones the root already refers to.
#[allow(clippy::too_many_arguments)]
fn verify_and_swap(
    client: &Client,
    config: &Config,
    secrets: &Secrets,
    lease: &Lease,
    id: u64,
    old: &str,
    new: &str,
    chunks: &HashSet<ChunkId>,
    required: &HashSet<ChunkId>,
) -> Result<(), Error> {
    let chunks: Vec<String> = chunks.iter().map(hex::encode).collect();
    let mut all: Vec<&str> = chunks.iter().map(String::as_str).collect();
    all.push(new);
    let required: HashSet<String> = required.iter().map(hex::encode).collect();
    let (fatal, broken): (Vec<&str>, Vec<&str>) = missing_chunks(client, config, secrets, &all)?
        .into_iter()
        .partition(|c| *c == new || required.contains(*c));
    if let Some(first) = fatal.first() {
        return Err(Error::Text(format!(
            "Not replacing the root, the server is missing {} of its chunks, for instance {first}",
            fatal.len()
        )));
    }
    if let Some(first) = broken.first() {
        warn!(
            "Root {id} was already broken, the server is missing {} of its chunks, \
             for instance {first}",
            broken.len()
        );
    }

    if old != new {
        let url = format!(
            "{}/roots/{}/{id}",
            config.server,
            hex::encode(secrets.bucket)
        );
        let body = format!("{old}\0{new}");
        check_response(&mut || {
            lease
                .apply(client.post(&url))
                .basic_auth(&config.user, Some(&config.password))
                .body(body.clone())
                .send()
        })
        .map_err(|e| match e {
            Error::HttpStatus(reqwest::StatusCode::CONFLICT) => {
                Error::Msg("Not replacing the root, it has changed or a prune is deleting data")
            }
            e => e,
        })?;
    }
    writeln!(
        std::io::stdout(),
        "{}",
        json!({"id": id, "old_hash": old, "new_hash": new})
    )?;
    Ok(())
}

/// Apply the changes read from stdin to a root
pub fn replace_root(
    id: u64,
    expect: &str,
    config: Config,
    secrets: Secrets,
    plugins: &mut [PluginBox],
) -> Result<(), Error> {
    let changes = parse_changes(&std::io::read_to_string(std::io::stdin())?)?;
    if changes.is_empty() {
        return Err(Error::Msg("No changes given"));
    }
    let lease = Lease::obtain(&config, &secrets)?;
    let client = http_client()?;
    if root_hash(&client, &config, &secrets, id)? != expect {
        return Err(Error::Msg("The root is not the expected one"));
    }
    let mut listing_client = http_client()?;
    let mut cache = Cache::from_config(&config)?;
    let listing = get_chunk_cached(
        &mut listing_client,
        &config,
        &secrets,
        cache.as_mut(),
        expect,
    )?;
    let edited = edit_listing(&listing, &changes, plugins)?;
    let new = upload(&client, &config, &secrets, &edited.listing)?;
    verify_and_swap(
        &client,
        &config,
        &secrets,
        &lease,
        id,
        expect,
        &new,
        &edited.chunks,
        &edited.added,
    )
}

/// Point a root at an earlier listing
pub fn swap_root(
    id: u64,
    expected: &str,
    new: &str,
    config: Config,
    secrets: Secrets,
    plugins: &mut [PluginBox],
) -> Result<(), Error> {
    add_chunks(&mut HashSet::new(), new)?;
    let lease = Lease::obtain(&config, &secrets)?;
    let client = http_client()?;
    if root_hash(&client, &config, &secrets, id)? != expected {
        return Err(Error::Msg("The root is not the expected one"));
    }
    // Not from the cache, the listing has to be on the server
    let listing = get_chunk_cached(&mut http_client()?, &config, &secrets, None, new)?;
    let chunks = referenced_chunks(&listing, plugins)?;
    // Undoing must not bring back a broken root, so everything is required
    verify_and_swap(
        &client, &config, &secrets, &lease, id, expected, new, &chunks, &chunks,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi_stable::sabi_trait::TD_Opaque;
    use abi_stable::std_types::{RCowStr, RStr, RString};
    use merkel_backup_plugin::{
        BackupContextRef, Plugin, Plugin_TO, ReadContextRef, Result as PResult,
    };

    /// Ent lines are `name\0chunks\0size`
    struct Fake;

    impl Plugin for Fake {
        fn plugin(&self) -> RCowStr<'static> {
            "fake".into()
        }
        fn name(&self) -> RCowStr<'static> {
            "one".into()
        }
        fn scan(&mut self, _: BackupContextRef) -> PResult<()> {
            unimplemented!()
        }
        fn backup(&mut self, _: BackupContextRef) -> PResult<()> {
            unimplemented!()
        }
        fn parse_ent<'a>(&mut self, line: RStr<'a>) -> PResult<ParsedEnt<'a>> {
            let mut fields = line.as_str().split('\0');
            ROk(ParsedEnt {
                etype: "db".into(),
                name: fields.next().unwrap().into(),
                chunks: fields.next().unwrap().into(),
                size: fields.next().unwrap().parse().unwrap(),
            })
        }
        fn validate_ent(&mut self, _: RStr, _: bool, _: ReadContextRef) -> PResult<()> {
            unimplemented!()
        }
        fn ent_matches_pattern(&mut self, _: RStr, _: RStr) -> PResult<bool> {
            unimplemented!()
        }
        fn recover_ent(
            &mut self,
            _: RStr,
            _: RStr,
            _: bool,
            _: bool,
            _: ReadContextRef,
        ) -> PResult<()> {
            unimplemented!()
        }
        fn hash_ent<'a>(&mut self, _: RStr<'a>, _: ReadContextRef) -> PResult<RString> {
            unimplemented!()
        }
        fn rewrite_ent(&mut self, line: RStr, chunks: RStr, size: i64) -> PResult<RString> {
            let name = line.as_str().split('\0').next().unwrap();
            ROk(format!("{name}\0{chunks}\0{size}").into())
        }
    }

    fn hash(c: char) -> String {
        std::iter::repeat_n(c, 64).collect()
    }

    fn row(path: &str, etype: &str, size: u64, content: &str) -> String {
        format!("{path}\0{etype}\0{size}\0{content}\0420\01\02\03\04")
    }

    fn edit(rows: &[String], changes: &str) -> Result<(Vec<String>, HashSet<ChunkId>), Error> {
        let compressed = lzma::compress(rows.join("\0\0").as_bytes(), 1)?;
        let mut plugins = [Plugin_TO::from_value(Fake, TD_Opaque)];
        let edited = edit_listing(&compressed, &parse_changes(changes)?, &mut plugins)?;
        let mut new_rows = Vec::new();
        for_each_row(&edited.listing, |row| {
            new_rows.push(row.to_string());
            Ok(())
        })?;
        Ok((new_rows, edited.chunks))
    }

    fn listing() -> Vec<String> {
        vec![
            row("/d", "dir", 0, "0"),
            row("/d/user", "dir", 0, "0"),
            row("/d/user/a", "file", 3, &hash('a')),
            // Not below /d/user
            row("/d/user2", "file", 3, &hash('b')),
            row(
                "/d/dump",
                "file",
                6,
                &format!("{},{}", hash('c'), hash('d')),
            ),
            row("/d/link", "link", 0, "/d/user/a"),
            format!("@fake\0one\0table\0{}\09", hash('e')),
        ]
    }

    #[test]
    fn edits_only_the_changed_rows() {
        let rows = listing();
        let changes = format!(
            "{{\"path\": \"/d/user/\", \"remove\": true}}\n\
             {{\"path\": \"/d/dump\", \"chunks\": [\"{}\"], \"size\": 2}}\n\
             {{\"path\": \"table\", \"plugin\": \"fake/one\", \"chunks\": [\"{}\"], \"size\": 5}}\n",
            hash('f'),
            hash('0'),
        );
        let (new_rows, chunks) = edit(&rows, &changes).unwrap();
        assert_eq!(
            new_rows,
            [
                rows[0].clone(),
                rows[3].clone(),
                row("/d/dump", "file", 2, &hash('f')),
                rows[5].clone(),
                format!("@fake\0one\0table\0{}\05", hash('0')),
            ]
        );
        let mut expected = HashSet::new();
        for c in ['b', 'f', '0'] {
            add_chunks(&mut expected, &hash(c)).unwrap();
        }
        assert_eq!(chunks, expected);
    }

    #[test]
    fn rejects_changes_which_do_not_apply() {
        let content = |path: &str| {
            format!(
                "{{\"path\": \"{path}\", \"chunks\": [\"{}\"], \"size\": 2}}",
                hash('f')
            )
        };
        for changes in [
            "{\"path\": \"/d/missing\", \"remove\": true}".to_string(),
            "{\"path\": \"table\", \"remove\": true}".to_string(),
            content("/d/user"),
            format!(
                "{{\"path\": \"/d/user\", \"remove\": true}}\n{}",
                content("/d/user/a")
            ),
            "{\"path\": \"/d/dump\", \"chunks\": [], \"size\": 2}".to_string(),
            "{\"path\": \"/d/dump\"}".to_string(),
        ] {
            assert!(edit(&listing(), &changes).is_err(), "{changes}");
        }
    }

    #[test]
    fn splits_rows_like_the_uncompressed_listing() {
        let text = "a\0b\0\0c\0\0\0d\0\0e";
        let mut rows = Vec::new();
        for_each_row(&lzma::compress(text.as_bytes(), 1).unwrap(), |row| {
            rows.push(row.to_string());
            Ok(())
        })
        .unwrap();
        assert_eq!(rows, text.split("\0\0").collect::<Vec<_>>());
    }
}
