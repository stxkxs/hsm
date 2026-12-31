//! Writing and removing files that hold encrypted keys

use rand::RngCore;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

/// Write a file with restricted permissions (0o600 on Unix)
///
/// The new content overwrites the old one. So an update of the same size needs no free
/// space, and leaves no copy of the old content in free blocks.
pub(crate) fn write_restricted(path: &Path, content: &[u8]) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(false);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(path)?;
    file.write_all(content)?;
    file.set_len(content.len() as u64)?;
    file.sync_all()
}

/// Overwrite a file with random bytes, then remove it
///
/// This does not reach older copies of the content: some file systems and SSDs write
/// to a new place every time, and snapshots and backups keep what they have.
pub(crate) fn overwrite_and_remove(path: &Path) -> io::Result<()> {
    // Remove the file even if this fails.
    let _ = overwrite(path);
    fs::remove_file(path)
}

fn overwrite(path: &Path) -> io::Result<()> {
    // The file is not truncated: after that, the bytes could go to other blocks.
    let mut file = OpenOptions::new().write(true).open(path)?;
    let mut random_bytes = [0u8; 16 * 1024];
    let mut left = file.metadata()?.len();
    while left > 0 {
        let size = left.min(random_bytes.len() as u64) as usize;
        rand::thread_rng().fill_bytes(&mut random_bytes[..size]);
        file.write_all(&random_bytes[..size])?;
        left -= size as u64;
    }
    file.sync_all()
}

/// Make sure that files which were created, renamed or removed in a folder stay so after
/// a power loss
///
/// Not every system can do that. A missing folder is always an error.
pub(crate) fn sync_folder(path: &Path) -> io::Result<()> {
    if cfg!(not(unix)) {
        return fs::metadata(path).map(drop);
    }
    match File::open(path)?.sync_all() {
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => Ok(()),
        synced => synced,
    }
}

/// [`sync_folder`] for the folder of a file
pub(crate) fn sync_parent(file: &Path) -> io::Result<()> {
    match file.parent() {
        Some(folder) if folder != Path::new("") => sync_folder(folder),
        _ => sync_folder(Path::new(".")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_removed_file_is_overwritten_completely() {
        let temp_dir = TempDir::new().unwrap();
        // The second name of the file shows what was in it when it was removed.
        let [path, second_name] = ["file", "second"].map(|name| temp_dir.path().join(name));
        // This is larger than the buffer with the random bytes.
        write_restricted(&path, &[7; 40_000]).unwrap();
        fs::hard_link(&path, &second_name).unwrap();

        overwrite_and_remove(&path).unwrap();
        assert!(!path.exists());
        let left = fs::read(&second_name).unwrap();
        assert_eq!(left.len(), 40_000);
        assert!(!left.windows(8).any(|bytes| bytes == [7; 8]));
    }

    /// On a full disk, some file systems can't overwrite a file, but they can remove it.
    #[cfg(unix)]
    #[test]
    fn test_file_that_cannot_be_overwritten_is_removed() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("file");
        std::os::unix::fs::symlink("missing", &path).unwrap();
        overwrite_and_remove(&path).unwrap();
        fs::symlink_metadata(&path).unwrap_err();
    }

    /// The path of such a file has a parent, but it is empty.
    #[test]
    fn test_file_in_the_current_folder() {
        sync_parent(Path::new("file")).unwrap();
    }
}
