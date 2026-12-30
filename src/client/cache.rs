//! Local copies of downloaded chunks. They are stored exactly as on the server, so they are still
//! encrypted, and their content is verified against the hash every time they are used.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use log::warn;

use crate::shared::{Config, Error};

pub struct Cache {
    dir: PathBuf,
    limit: u64,
    /// The combined size of the cached chunks, once it has been computed
    size: Option<u64>,
}

/// Only files named like chunks are ever touched, in case the folder contains something else
fn is_chunk_name(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Cache {
    /// The configured cache, if any
    pub fn from_config(config: &Config) -> Result<Option<Cache>, Error> {
        if config.cache_dir.is_empty() {
            return Ok(None);
        }
        Cache::new(
            Path::new(&config.cache_dir),
            config.cache_size.saturating_mul(1024 * 1024 * 1024),
        )
        .map(Some)
    }

    pub fn new(dir: &Path, limit: u64) -> Result<Cache, Error> {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        Ok(Cache {
            dir: dir.to_path_buf(),
            limit,
            size: None,
        })
    }

    pub fn get(&self, hash: &str) -> Option<Vec<u8>> {
        if !is_chunk_name(hash) {
            return None;
        }
        let path = self.dir.join(hash);
        let data = fs::read(&path).ok()?;
        // The least recently used chunks are evicted first
        let _ = fs::File::options()
            .write(true)
            .open(path)
            .and_then(|f| f.set_modified(SystemTime::now()));
        Some(data)
    }

    pub fn remove(&mut self, hash: &str) {
        if is_chunk_name(hash) && fs::remove_file(self.dir.join(hash)).is_ok() {
            self.size = None;
        }
    }

    /// Store a chunk. Failures are not fatal as this is only a cache.
    pub fn put(&mut self, hash: &str, data: &[u8]) {
        if !is_chunk_name(hash) || data.len() as u64 > self.limit {
            return;
        }
        if let Err(e) = self.try_put(hash, data) {
            warn!("Unable to add to the cache: {e:?}");
        }
    }

    fn try_put(&mut self, hash: &str, data: &[u8]) -> Result<(), Error> {
        let temp = self.dir.join(format!("{hash}.{}", std::process::id()));
        fs::write(&temp, data)?;
        fs::rename(temp, self.dir.join(hash))?;
        let size = match self.size {
            Some(size) => size + data.len() as u64,
            None => self.files()?.iter().map(|f| f.1).sum(),
        };
        self.size = Some(size);
        if size > self.limit {
            self.evict()?;
        }
        Ok(())
    }

    /// Modification time, size and path of every cached chunk
    fn files(&self) -> Result<Vec<(SystemTime, u64, PathBuf)>, Error> {
        let mut files = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            if !entry.file_name().to_str().is_some_and(is_chunk_name) {
                continue;
            }
            // Another process may have removed it
            let Ok(md) = entry.metadata() else { continue };
            files.push((md.modified()?, md.len(), entry.path()));
        }
        Ok(files)
    }

    fn evict(&mut self) -> Result<(), Error> {
        let mut files = self.files()?;
        files.sort();
        let mut size: u64 = files.iter().map(|f| f.1).sum();
        // Leave some room, so we do not have to do this for every chunk
        for (_, len, path) in files {
            if size <= self.limit / 10 * 9 {
                break;
            }
            let _ = fs::remove_file(path);
            size -= len;
        }
        self.size = Some(size);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn evicts_least_recently_used_and_ignores_other_files() {
        let dir = std::env::temp_dir().join(format!("mbackup-cache-test-{}", std::process::id()));
        let mut cache = Cache::new(&dir, 100).unwrap();
        fs::write(dir.join("unrelated"), [0; 500]).unwrap();
        let [a, b, c] = ["a", "b", "c"].map(|v| v.repeat(64));
        let age = |name: &str, seconds| {
            fs::File::options()
                .write(true)
                .open(dir.join(name))
                .unwrap()
                .set_modified(SystemTime::now() - Duration::from_secs(seconds))
                .unwrap();
        };
        cache.put(&a, &[1; 40]);
        age(&a, 100);
        cache.put(&b, &[2; 40]);
        age(&b, 50);
        // Using `a` makes `b` the oldest
        assert!(cache.get(&a).is_some());
        cache.put(&c, &[3; 40]);
        assert!(cache.get(&a).is_some());
        assert!(cache.get(&b).is_none());
        assert!(cache.get(&c).is_some());
        assert!(dir.join("unrelated").exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
