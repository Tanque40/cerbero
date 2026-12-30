// SPDX-License-Identifier: AGPL-3.0-only
//! The vault file on disk: where it is, how it is replaced and who may change it.

use std::env;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

use crate::error::Error;

/// More than the largest file that the format allows, which is a little over
/// 64 MiB. A longer file is cut here and then rejected by its length.
const MAX_FILE_LEN: u64 = 65 * 1024 * 1024;

/// Where the vault is when the user does not choose a file.
pub fn default_path() -> Result<PathBuf, Error> {
    data_directory()
        .map(|directory| directory.join("cerbero").join("vault.cerbero"))
        .ok_or(Error::NoDefaultPath)
}

#[cfg(not(windows))]
fn data_directory() -> Option<PathBuf> {
    // The XDG specification says to ignore relative paths.
    absolute_from_environment("XDG_DATA_HOME").or_else(|| {
        env::home_dir()
            .filter(|home| home.is_absolute())
            .map(|home| home.join(".local").join("share"))
    })
}

#[cfg(windows)]
fn data_directory() -> Option<PathBuf> {
    absolute_from_environment("LOCALAPPDATA")
}

fn absolute_from_environment(variable: &str) -> Option<PathBuf> {
    env::var_os(variable)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

/// Reads a whole vault file.
pub fn read(path: &Path) -> Result<Vec<u8>, Error> {
    let file = File::open(path).map_err(|source| missing_or("open", path, source))?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE_LEN)
        .read_to_end(&mut bytes)
        .map_err(failed("read", path))?;
    Ok(bytes)
}

/// Permission to change a vault. Only one process at a time can hold it, so two
/// commands cannot overwrite each other's changes.
pub struct ExclusiveVault {
    path: PathBuf,
    /// The operating system releases the lock when this is closed, even if the
    /// process is killed.
    _lock: File,
}

impl ExclusiveVault {
    /// Locks an existing vault without waiting.
    pub fn lock(path: &Path) -> Result<Self, Error> {
        // Follow symbolic links now. Otherwise saving would replace the link
        // and leave the file that it points to out of date.
        let path = fs::canonicalize(path).map_err(|source| missing_or("open", path, source))?;
        // The vault itself cannot hold the lock, because saving replaces it.
        let mut lock_path = path.clone().into_os_string();
        lock_path.push(".lock");
        let lock_path = PathBuf::from(lock_path);
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let lock = options
            .open(&lock_path)
            .map_err(failed("create", &lock_path))?;
        match lock.try_lock() {
            Ok(()) => Ok(Self { path, _lock: lock }),
            Err(TryLockError::WouldBlock) => Err(Error::VaultBusy),
            Err(TryLockError::Error(source)) => Err(failed("lock", &lock_path)(source)),
        }
    }

    pub fn read(&self) -> Result<Vec<u8>, Error> {
        read(&self.path)
    }

    /// Replaces the vault. After a crash the file is either the old one or the
    /// new one, never a mix.
    pub fn replace(&self, contents: &[u8]) -> Result<(), Error> {
        let staged = StagedFile::write(&self.path, contents)?;
        staged
            .file
            .persist(&self.path)
            .map_err(|error| failed("replace", &self.path)(error.error))?;
        sync_directory(&self.path)
    }
}

/// A complete file on disk that does not have its final name yet. Dropping it
/// deletes it.
pub struct StagedFile {
    file: NamedTempFile,
    destination: PathBuf,
}

impl StagedFile {
    /// Writes next to the destination, because a rename is atomic only within
    /// one file system. The file is readable by its owner only.
    pub fn write(destination: &Path, contents: &[u8]) -> Result<Self, Error> {
        let directory = parent(destination);
        let mut file = tempfile::Builder::new()
            .prefix(".cerbero-")
            .tempfile_in(directory)
            .map_err(failed("create a file in", directory))?;
        file.write_all(contents)
            .and_then(|()| file.as_file().sync_all())
            .map_err(failed("write to", directory))?;
        Ok(Self {
            file,
            destination: destination.to_owned(),
        })
    }

    /// Gives the file its final name, unless something already has it.
    pub fn publish(self) -> Result<(), Error> {
        let Self { file, destination } = self;
        file.persist_noclobber(&destination).map_err(|error| {
            if error.error.kind() == io::ErrorKind::AlreadyExists {
                Error::VaultExists(destination.clone())
            } else {
                failed("create", &destination)(error.error)
            }
        })?;
        sync_directory(&destination)
    }
}

/// Creates the directory of a new vault, readable by its owner only. Leaves an
/// existing directory as it is.
pub fn create_directory(vault: &Path) -> Result<(), Error> {
    let directory = parent(vault);
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(directory)
        .map_err(failed("create", directory))
}

fn parent(path: &Path) -> &Path {
    match path.parent() {
        Some(directory) if !directory.as_os_str().is_empty() => directory,
        _ => Path::new("."),
    }
}

/// Makes a rename survive a power failure. Windows cannot open a directory as a
/// file, and does not need this.
fn sync_directory(path: &Path) -> Result<(), Error> {
    if cfg!(unix) {
        let directory = parent(path);
        File::open(directory)
            .and_then(|directory| directory.sync_all())
            .map_err(failed("flush", directory))?;
    }
    Ok(())
}

fn failed(action: &'static str, path: &Path) -> impl FnOnce(io::Error) -> Error {
    let path = path.to_owned();
    move |source| Error::File {
        action,
        path,
        source,
    }
}

fn missing_or(action: &'static str, path: &Path, source: io::Error) -> Error {
    if source.kind() == io::ErrorKind::NotFound {
        Error::NoVault(path.to_owned())
    } else {
        failed(action, path)(source)
    }
}
