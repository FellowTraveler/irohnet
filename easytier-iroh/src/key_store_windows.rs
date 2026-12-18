//! Windows-specific key file creation, reparse-point checks, and ACL hardening.

use std::{
    fs::{self, File, OpenOptions},
    io,
    os::windows::fs::{MetadataExt as _, OpenOptionsExt as _},
    path::Path,
    process::Command,
};

use anyhow::{Context as _, ensure};

/// Win32 `FILE_ATTRIBUTE_REPARSE_POINT`.
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// Win32 `FILE_FLAG_OPEN_REPARSE_POINT` (prevents following symlinks/junctions on open).
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Win32 `ERROR_LOCK_VIOLATION`.
const ERROR_LOCK_VIOLATION: i32 = 33;

pub(super) fn create_restricted_temp_key(tmp_path: &Path) -> anyhow::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_path)
        .with_context(|| format!("failed to create temp device key {}", tmp_path.display()))
}

pub(super) fn finalize_created_key(key_path: &Path) -> anyhow::Result<()> {
    // Strip inherited ACEs and restrict key access to SYSTEM, Administrators,
    // and the current user (best-effort if icacls is unavailable in a sandbox).
    let mut cmd = Command::new("icacls");
    cmd.arg(key_path)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg("*S-1-5-18:(F)")
        .arg("*S-1-5-32-544:(F)");
    if let Ok(user) = std::env::var("USERNAME")
        && !user.is_empty()
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        cmd.arg(format!("{user}:(F)"));
    }
    match cmd.output() {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            tracing::warn!(
                path = %key_path.display(),
                stderr = %String::from_utf8_lossy(&out.stderr).trim(),
                "icacls could not tighten ACLs on new device key; verify NTFS permissions manually"
            );
        }
        Err(err) => {
            tracing::warn!(
                path = %key_path.display(),
                %err,
                "could not run icacls to tighten ACLs on new device key"
            );
        }
    }
    Ok(())
}

pub(super) fn open_readonly_no_follow(key_path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(key_path)
}

pub(super) fn open_and_check_permissions(key_path: &Path) -> anyhow::Result<File> {
    let file = open_readonly_no_follow(key_path)
        .with_context(|| format!("failed to open device key {}", key_path.display()))?;
    verify_file_permissions(&file, key_path)?;
    Ok(file)
}

pub(super) fn verify_file_permissions(file: &File, key_path: &Path) -> anyhow::Result<()> {
    let link_meta = fs::symlink_metadata(key_path)
        .with_context(|| format!("failed to inspect device key {}", key_path.display()))?;
    ensure!(
        link_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "refusing to use symlink/reparse-point device key {}",
        key_path.display()
    );
    let meta = file
        .metadata()
        .with_context(|| format!("failed to stat device key {}", key_path.display()))?;
    ensure!(
        meta.is_file(),
        "device key path {} is not a regular file",
        key_path.display()
    );
    Ok(())
}

pub(super) fn is_lock_violation_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|io_err| io_err.raw_os_error() == Some(ERROR_LOCK_VIOLATION))
    })
}
