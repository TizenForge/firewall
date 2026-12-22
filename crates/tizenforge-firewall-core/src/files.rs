//! Files in the data folder that the root service and the owner app exchange.
use std::ffi::{CStr, CString};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

const LABEL: &CStr = c"security.SMACK64";
const LIMIT: u64 = 256 * 1024;

/// Reads a regular file. An owner app can write the folder, so the root service must not follow a link or wait on a pipe.
pub fn read(path: &Path) -> io::Result<String> {
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    let data = file.metadata()?;
    if !data.is_file() || data.len() > LIMIT {
        return Err(io::Error::other("not a small regular file"));
    }
    let mut text = String::new();
    file.take(LIMIT).read_to_string(&mut text)?;
    Ok(text)
}

/// A value that changes when another file takes the place of `path`.
pub fn stamp(path: &Path) -> Option<(u64, u64, i64, i64)> {
    let data = fs::symlink_metadata(path).ok()?;
    Some((data.ino(), data.len(), data.mtime(), data.mtime_nsec()))
}

/// The new file gets the label of the folder, so that the owner app can read it.
pub fn replace(folder: &Path, name: &str, text: &str, durable: bool) -> io::Result<()> {
    swap(folder, name, text, durable, 0o644, folder)
}

/// The new file gets the label of the file `label`.
pub fn place(folder: &Path, name: &str, text: &str, label: &Path) -> io::Result<()> {
    swap(folder, name, text, false, 0o644, label)
}

/// Changes a file of another program and keeps its permissions and its label.
pub fn rewrite(folder: &Path, name: &str, text: &str) -> io::Result<()> {
    let old = folder.join(name);
    let mode = fs::symlink_metadata(&old)?.mode() & 0o777;
    swap(folder, name, text, true, mode, &old)
}

fn swap(folder: &Path, name: &str, text: &str, durable: bool, mode: u32, label: &Path) -> io::Result<()> {
    let pending = folder.join(format!(".{name}.pending"));
    let _ = fs::remove_file(&pending);
    // create_new does not follow a symbolic link.
    let mut file = OpenOptions::new().write(true).create_new(true).mode(mode).open(&pending)?;
    file.write_all(text.as_bytes())?;
    if durable {
        file.sync_all()?;
    }
    copy_label(label, &pending)?;
    fs::rename(pending, folder.join(name))
}

/// Smack gives a file the label of the root service, which the owner app cannot read. The folder has the right one.
fn copy_label(from: &Path, to: &Path) -> io::Result<()> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    let text = |path: &Path| CString::new(path.as_os_str().as_encoded_bytes());
    let (from, to) = (text(from)?, text(to)?);
    let mut label = [0u8; 256];
    // SAFETY: the strings end with a null byte, and the length is the length of the buffer.
    let size = unsafe { libc::lgetxattr(from.as_ptr(), LABEL.as_ptr(), label.as_mut_ptr().cast(), label.len()) };
    let Ok(size) = usize::try_from(size) else {
        let e = io::Error::last_os_error();
        // A computer without Smack has no labels.
        return if matches!(e.raw_os_error(), Some(libc::ENODATA | libc::EOPNOTSUPP)) { Ok(()) } else { Err(e) };
    };
    // SAFETY: as above, and the kernel wrote `size` bytes to the buffer.
    if unsafe { libc::lsetxattr(to.as_ptr(), LABEL.as_ptr(), label.as_ptr().cast(), size, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn scratch(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("firewall-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replace_changes_the_stamp_and_read_refuses_links() {
        let folder = scratch("files");
        replace(&folder, "a", "one", true).unwrap();
        let first = stamp(&folder.join("a"));
        replace(&folder, "a", "two", false).unwrap();
        assert_eq!(read(&folder.join("a")).unwrap(), "two");
        assert_ne!(first, stamp(&folder.join("a")));
        std::os::unix::fs::symlink("a", folder.join("link")).unwrap();
        assert!(read(&folder.join("link")).is_err());
        fs::remove_dir_all(folder).unwrap();
    }
}
