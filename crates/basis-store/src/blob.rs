use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use basis_core::BlobHash;

use crate::StoreError;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Content-addressed on-disk blob store keyed by BLAKE3 [`BlobHash`].
///
/// Blobs are stored write-once and deduplicated under `<root>/<hex[0..2]>/<hex>`.
/// Writes go through a synced temporary file followed by atomic rename.
#[derive(Debug, Clone)]
pub struct BlobStore {
    root: PathBuf,
}

impl BlobStore {
    /// Opens (or initializes) a [`BlobStore`] rooted at `root`.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    /// Returns the filesystem root directory of this blob store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Stores `data` once under its BLAKE3 [`BlobHash`].
    ///
    /// If the blob already exists on disk, this is a deduplicated no-op.
    pub fn put(&self, data: &[u8]) -> Result<BlobHash, StoreError> {
        let hash = BlobHash::of_bytes(data);
        let path = self.blob_path(hash);
        if path.exists() {
            return Ok(hash);
        }

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let tmp_name = format!("{}.tmp.{pid}.{seq}", hash);
        let tmp_path = path.with_file_name(tmp_name);

        let write_result = (|| -> Result<(), StoreError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            file.write_all(data)?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(err) = fs::rename(&tmp_path, &path) {
            let _ = fs::remove_file(&tmp_path);
            if path.exists() {
                return Ok(hash);
            }
            return Err(err.into());
        }

        Ok(hash)
    }

    /// Reads a blob by [`BlobHash`] and verifies its BLAKE3 integrity.
    pub fn get(&self, hash: BlobHash) -> Result<Vec<u8>, StoreError> {
        let path = self.blob_path(hash);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(StoreError::BlobNotFound(hash));
            }
            Err(err) => return Err(err.into()),
        };

        let actual = BlobHash::of_bytes(&bytes);
        if actual != hash {
            return Err(StoreError::BlobCorruption {
                expected: hash,
                actual,
            });
        }

        Ok(bytes)
    }

    /// Returns `true` if the blob file exists on disk.
    #[must_use]
    pub fn exists(&self, hash: BlobHash) -> bool {
        self.blob_path(hash).is_file()
    }

    /// Lists all valid [`BlobHash`] entries currently stored on disk.
    pub fn list_all(&self) -> Result<BTreeSet<BlobHash>, StoreError> {
        let mut hashes = BTreeSet::new();
        if !self.root.exists() {
            return Ok(hashes);
        }

        for shard_entry in fs::read_dir(&self.root)? {
            let shard_entry = shard_entry?;
            let shard_path = shard_entry.path();
            if !shard_path.is_dir() {
                continue;
            }
            for blob_entry in fs::read_dir(&shard_path)? {
                let blob_entry = blob_entry?;
                let blob_path = blob_entry.path();
                if !blob_path.is_file() {
                    continue;
                }
                let Some(name) = blob_path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.len() == 64 {
                    if let Ok(hash) = BlobHash::from_str(name) {
                        hashes.insert(hash);
                    }
                }
            }
        }

        Ok(hashes)
    }

    /// Deletes a blob by [`BlobHash`]. Returns `true` if the blob existed and was removed.
    pub fn delete(&self, hash: BlobHash) -> Result<bool, StoreError> {
        let path = self.blob_path(hash);
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    fn blob_path(&self, hash: BlobHash) -> PathBuf {
        let hex = hash.to_string();
        let shard = hex.get(0..2).unwrap_or("00");
        self.root.join(shard).join(hex)
    }
}
