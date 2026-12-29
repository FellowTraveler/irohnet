//! Linux `--system` / `--multi` installation helpers for `irohnet join`.

use std::path::{Path, PathBuf};

use anyhow::ensure;
use easytier_iroh::status::DEFAULT_STATUS_SOCKET;

/// Default configuration directory when neither `--out-dir` nor `--multi` overrides it.
#[cfg(unix)]
pub(crate) const DEFAULT_CONFIG_DIR: &str = "/etc/irohnet";
#[cfg(windows)]
pub(crate) const DEFAULT_CONFIG_DIR: &str = r"C:\ProgramData\irohnet";

/// Resolved filesystem layout for `irohnet join`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JoinPaths {
    pub(crate) config_dir: PathBuf,
    pub(crate) state_dir: PathBuf,
    pub(crate) key_path: PathBuf,
    pub(crate) bundle_path: PathBuf,
    pub(crate) node_toml_path: PathBuf,
    pub(crate) status_socket: PathBuf,
}

/// Resolved Linux service account metadata for `--system <user>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SystemAccount {
    pub(crate) username: String,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) home_dir: PathBuf,
}

pub(crate) fn validate_system_username(username: &str) -> anyhow::Result<()> {
    let bytes = username.as_bytes();
    let valid = (1..=32).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
    ensure!(
        valid,
        "invalid --system user {username:?}: use 1..=32 lowercase ASCII letters, digits, '-' or '_' starting with a letter or '_'"
    );
    Ok(())
}

pub(crate) fn validate_multi_name(name: &str) -> anyhow::Result<()> {
    let bytes = name.as_bytes();
    let valid = (1..=63).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
    ensure!(
        valid,
        "invalid --multi config name {name:?}: use 1..=63 lowercase ASCII letters, digits, '-' or '_' starting with a letter or digit"
    );
    Ok(())
}

/// Maps placeholder/unusable system home directories (such as `/nonexistent` or
/// `/var/empty` left by legacy `useradd` scripts) to `/var/lib/<username>`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn normalize_system_home(username: &str, home: PathBuf) -> PathBuf {
    let unusable = home.as_os_str().is_empty()
        || matches!(
            home.to_str(),
            Some("/" | "/nonexistent" | "/dev/null" | "/var/empty")
        );
    if unusable {
        PathBuf::from(format!("/var/lib/{username}"))
    } else {
        home
    }
}

/// Computes config/state/key/bundle/socket paths for `irohnet join`.
pub(crate) fn plan_join_paths(
    explicit_out_dir: Option<&Path>,
    system_home: Option<&Path>,
    multi: Option<&str>,
    explicit_status_socket: Option<&Path>,
) -> anyhow::Result<JoinPaths> {
    if let Some(m) = multi {
        validate_multi_name(m)?;
    }
    let config_dir = match (explicit_out_dir, multi) {
        (Some(dir), _) => dir.to_path_buf(),
        (None, Some(m)) => PathBuf::from(DEFAULT_CONFIG_DIR).join(m),
        (None, None) => PathBuf::from(DEFAULT_CONFIG_DIR),
    };
    let state_dir = match (system_home, multi) {
        (Some(home), Some(m)) => home.join(m),
        (Some(home), None) => home.to_path_buf(),
        (None, _) => config_dir.clone(),
    };
    let status_socket = match explicit_status_socket {
        Some(sock) => sock.to_path_buf(),
        None if system_home.is_some() => match multi {
            Some(m) => PathBuf::from(format!("/run/irohnet/{m}/status.sock")),
            None => PathBuf::from("/run/irohnet/status.sock"),
        },
        None => PathBuf::from(DEFAULT_STATUS_SOCKET),
    };
    Ok(JoinPaths {
        key_path: config_dir.join("device.key"),
        node_toml_path: config_dir.join("node.toml"),
        bundle_path: state_dir.join("bundle.signed"),
        config_dir,
        state_dir,
        status_socket,
    })
}

/// Ensures the Linux system account exists (creating it with home `/var/lib/<user>`
/// if absent) and returns its UID, GID, and home directory.
#[cfg(target_os = "linux")]
pub(crate) fn ensure_system_account(username: &str) -> anyhow::Result<SystemAccount> {
    use anyhow::Context as _;

    validate_system_username(username)?;
    // SAFETY: `geteuid()` is a standard POSIX query with no memory safety preconditions.
    let euid = unsafe { libc::geteuid() };
    ensure!(
        euid == 0,
        "--system requires root privileges (re-run with sudo)"
    );

    if let Some(acct) = lookup_passwd(username)? {
        return Ok(acct);
    }

    let home_dir = format!("/var/lib/{username}");
    let nologin = ["/usr/sbin/nologin", "/sbin/nologin", "/bin/false"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .unwrap_or("/bin/false");

    let status = std::process::Command::new("useradd")
        .args([
            "--system",
            "--home-dir",
            &home_dir,
            "--create-home",
            "--shell",
            nologin,
            "--user-group",
            "--",
            username,
        ])
        .status()
        .with_context(|| format!("failed to invoke useradd to create system user {username:?}"))?;
    ensure!(
        status.success(),
        "useradd failed while creating system user {username:?} (exit status {status})"
    );

    lookup_passwd(username)?.ok_or_else(|| {
        anyhow::anyhow!("system user {username:?} was created but could not be resolved")
    })
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn ensure_system_account(username: &str) -> anyhow::Result<SystemAccount> {
    validate_system_username(username)?;
    anyhow::bail!("--system is only supported on Linux (omit --system on this OS)")
}

#[cfg(any(target_os = "linux", all(unix, test)))]
fn reject_symlink_ancestors(base: &Path, target: &Path) -> anyhow::Result<()> {
    use anyhow::Context as _;
    ensure!(
        !std::fs::symlink_metadata(base)
            .with_context(|| format!("failed to inspect {}", base.display()))?
            .file_type()
            .is_symlink(),
        "refusing symlink at {}",
        base.display()
    );
    if let Ok(rel) = target.strip_prefix(base) {
        let mut cur = base.to_path_buf();
        for comp in rel.components() {
            cur.push(comp);
            if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                ensure!(
                    !meta.file_type().is_symlink(),
                    "refusing symlink component at {}",
                    cur.display()
                );
            }
        }
    }
    Ok(())
}

/// Opens `path` with `O_NOFOLLOW | O_CLOEXEC` and applies `fchown` + `fchmod`
/// directly on the open descriptor to prevent symlink-following privilege escalation.
#[cfg(any(target_os = "linux", all(unix, test)))]
fn set_owner_mode_nofollow(
    path: &Path,
    uid: u32,
    gid: u32,
    mode: u32,
    expect_dir: bool,
) -> anyhow::Result<()> {
    use std::{
        fs::OpenOptions,
        os::unix::{fs::OpenOptionsExt as _, io::AsRawFd as _},
    };

    use anyhow::Context as _;

    let mut flags = libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    if expect_dir {
        flags |= libc::O_DIRECTORY;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .with_context(|| {
            format!(
                "failed to open {} without following symlinks",
                path.display()
            )
        })?;
    let meta = file
        .metadata()
        .with_context(|| format!("failed to stat {}", path.display()))?;
    if expect_dir {
        ensure!(meta.is_dir(), "{} is not a directory", path.display());
    } else {
        ensure!(meta.is_file(), "{} is not a regular file", path.display());
    }
    let fd = file.as_raw_fd();
    // SAFETY: `fd` is a valid open descriptor owned by `file`.
    let rc_chown = unsafe { libc::fchown(fd, uid as libc::uid_t, gid as libc::gid_t) };
    ensure!(
        rc_chown == 0,
        "fchown {} to {uid}:{gid} failed: {}",
        path.display(),
        std::io::Error::last_os_error()
    );
    // SAFETY: `fd` is a valid open descriptor owned by `file`.
    let rc_chmod = unsafe { libc::fchmod(fd, mode as libc::mode_t) };
    ensure!(
        rc_chmod == 0,
        "fchmod {} to {mode:04o} failed: {}",
        path.display(),
        std::io::Error::last_os_error()
    );
    Ok(())
}

/// Sets ownership and permissions on all config/state directories and files in
/// `--system` mode so `/etc` remains read-only (`root:<group> 0750`, key `0440`,
/// `node.toml` `0640`) while the service home holds writable bundle state (`0640`).
#[cfg(target_os = "linux")]
pub(crate) fn apply_system_permissions(
    account: &SystemAccount,
    paths: &JoinPaths,
    serial_path: &Path,
) -> anyhow::Result<()> {
    use easytier_iroh::key_store::public_id_path;

    reject_symlink_ancestors(&account.home_dir, &paths.state_dir)?;
    reject_symlink_ancestors(&paths.state_dir, &paths.bundle_path)?;
    reject_symlink_ancestors(&paths.state_dir, serial_path)?;

    if let Some(parent) = paths.config_dir.parent()
        && parent == Path::new(DEFAULT_CONFIG_DIR)
        && parent.exists()
    {
        // Keep the shared `/etc/irohnet` parent traversable across multiple
        // `--multi` instances that may run under distinct service accounts.
        set_owner_mode_nofollow(parent, 0, 0, 0o755, true)?;
    }
    set_owner_mode_nofollow(&paths.config_dir, 0, account.gid, 0o750, true)?;
    set_owner_mode_nofollow(&paths.key_path, 0, account.gid, 0o440, false)?;
    let pub_path = public_id_path(&paths.key_path);
    if pub_path.exists() {
        set_owner_mode_nofollow(&pub_path, 0, account.gid, 0o644, false)?;
    }
    set_owner_mode_nofollow(&paths.node_toml_path, 0, account.gid, 0o640, false)?;

    if paths.state_dir != account.home_dir && account.home_dir.exists() {
        set_owner_mode_nofollow(&account.home_dir, account.uid, account.gid, 0o750, true)?;
    }
    set_owner_mode_nofollow(&paths.state_dir, account.uid, account.gid, 0o750, true)?;
    set_owner_mode_nofollow(&paths.bundle_path, account.uid, account.gid, 0o640, false)?;
    if std::fs::symlink_metadata(serial_path).is_ok() {
        set_owner_mode_nofollow(serial_path, account.uid, account.gid, 0o640, false)?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn apply_system_permissions(
    _account: &SystemAccount,
    _paths: &JoinPaths,
    _serial_path: &Path,
) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(target_os = "linux")]
fn lookup_passwd(username: &str) -> anyhow::Result<Option<SystemAccount>> {
    use std::ffi::{CStr, CString, OsStr};
    use std::os::unix::ffi::OsStrExt as _;

    let cname = CString::new(username).map_err(|_| anyhow::anyhow!("username contains NUL"))?;
    let mut buf_len = 16 * 1024usize;
    loop {
        let mut buf = vec![0u8; buf_len];
        let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: `getpwnam_r` writes into our owned `pwd` and `buf` and sets `result`.
        let rc = unsafe {
            libc::getpwnam_r(
                cname.as_ptr(),
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf_len < 1024 * 1024 {
            buf_len *= 2;
            continue;
        }
        ensure!(rc == 0, "getpwnam_r failed for {username:?} (errno {rc})");
        if result.is_null() {
            return Ok(None);
        }
        // SAFETY: `result` is non-null and `rc == 0`, so `pwd` was initialized by `getpwnam_r`.
        let pwd = unsafe { pwd.assume_init() };
        let home_bytes = if pwd.pw_dir.is_null() {
            b"".as_slice()
        } else {
            // SAFETY: `pw_dir` points to a NUL-terminated string inside `buf`.
            unsafe { CStr::from_ptr(pwd.pw_dir).to_bytes() }
        };
        let home_dir =
            normalize_system_home(username, PathBuf::from(OsStr::from_bytes(home_bytes)));
        return Ok(Some(SystemAccount {
            username: username.to_owned(),
            uid: pwd.pw_uid,
            gid: pwd.pw_gid,
            home_dir,
        }));
    }
}

#[cfg(test)]
#[path = "system_install_tests.rs"]
mod tests;
