//! Unix-specific key file creation, `O_NOFOLLOW`, and `fstat` permission checks.

use std::{
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
    path::Path,
};

use anyhow::{Context as _, ensure};

use super::SECRET_KEY_MODE;

/// Permission bits forbidden on a user-owned secret key file (any group/other access).
const FORBIDDEN_MODE_BITS: u32 = 0o077;

/// Permission bits forbidden on a root-owned key shared read-only with a
/// service group (allows `0600`, `0400`, `0640`, and `0440`).
const FORBIDDEN_ROOT_GROUP_MODE_BITS: u32 = 0o037;

pub(super) fn create_restricted_temp_key(tmp_path: &Path) -> anyhow::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(SECRET_KEY_MODE)
        .open(tmp_path)
        .with_context(|| format!("failed to create temp device key {}", tmp_path.display()))?;
    file.set_permissions(fs::Permissions::from_mode(SECRET_KEY_MODE))
        .with_context(|| {
            format!(
                "failed to enforce 0600 on temp device key {}",
                tmp_path.display()
            )
        })?;
    Ok(file)
}

pub(super) fn finalize_created_key(key_path: &Path, _remove_on_error: bool) -> anyhow::Result<()> {
    if let Some(parent) = key_path.parent().filter(|p| !p.as_os_str().is_empty())
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

pub(super) fn open_readonly_no_follow(key_path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(key_path)
}

pub(super) fn open_and_check_permissions(key_path: &Path) -> anyhow::Result<File> {
    let file = open_readonly_no_follow(key_path)
        .with_context(|| format!("failed to open device key {}", key_path.display()))?;
    verify_file_permissions(&file, key_path)?;
    Ok(file)
}

pub(super) fn verify_file_permissions(file: &File, key_path: &Path) -> anyhow::Result<()> {
    let meta = file
        .metadata()
        .with_context(|| format!("failed to stat device key {}", key_path.display()))?;
    ensure!(
        meta.is_file(),
        "device key path {} is not a regular file",
        key_path.display()
    );
    // SAFETY: `geteuid()` is a standard POSIX query with no memory safety preconditions.
    let euid = unsafe { libc::geteuid() };
    check_key_owner_and_mode(meta.uid(), euid, meta.permissions().mode(), key_path)
}

pub(super) fn check_key_owner_and_mode(
    uid: u32,
    euid: u32,
    mode: u32,
    key_path: &Path,
) -> anyhow::Result<()> {
    let perms = mode & 0o777;
    if uid == 0 {
        ensure!(
            perms & FORBIDDEN_ROOT_GROUP_MODE_BITS == 0,
            "refusing to use root-owned device key {} with insecure permissions {:04o}; expected 0600, 0400, 0640, or 0440",
            key_path.display(),
            perms
        );
        return Ok(());
    }
    ensure!(
        uid == euid,
        "refusing to use device key {} owned by uid {} (expected current euid {euid} or root uid 0)",
        key_path.display(),
        uid
    );
    ensure!(
        perms & FORBIDDEN_MODE_BITS == 0,
        "refusing to use device key {} with insecure permissions {:04o}; expected 0600 or 0400",
        key_path.display(),
        perms
    );
    Ok(())
}

pub(super) fn is_lock_violation_error(_err: &anyhow::Error) -> bool {
    false
}
