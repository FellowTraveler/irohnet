//! Windows-specific key file creation, reparse-point checks, and fail-closed NTFS ACL hardening.

use std::{
    fs::{self, File, OpenOptions},
    io,
    os::windows::{
        fs::{MetadataExt as _, OpenOptionsExt as _},
        io::AsRawHandle as _,
    },
    path::Path,
    process::Command,
    ptr,
};

use anyhow::{Context as _, anyhow, bail, ensure};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree},
    Security::{
        Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
            GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
        },
        DACL_SECURITY_INFORMATION, GetTokenInformation, PSECURITY_DESCRIPTOR, TOKEN_QUERY,
        TOKEN_USER, TokenUser,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

/// Win32 `FILE_ATTRIBUTE_REPARSE_POINT`.
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// Win32 `FILE_FLAG_OPEN_REPARSE_POINT` (prevents following symlinks/junctions on open).
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Win32 `ERROR_LOCK_VIOLATION`.
const ERROR_LOCK_VIOLATION: i32 = 33;

/// Well-known SDDL trustees that must NEVER hold Allow ACEs on a secret key file.
const FORBIDDEN_TRUSTEES: &[&str] = &[
    "WD",
    "BU",
    "AU",
    "AN",
    "IU",
    "S-1-1-0",
    "S-1-5-32-545",
    "S-1-5-11",
    "S-1-5-7",
    "S-1-5-4",
];

pub(super) fn create_restricted_temp_key(tmp_path: &Path) -> anyhow::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_path)
        .with_context(|| format!("failed to create temp device key {}", tmp_path.display()))?;
    // Tighten NTFS ACL BEFORE any secret bytes are written so the key is never
    // exposed under inherited directory permissions. Fail closed on error.
    if let Err(err) = apply_restricted_acl(tmp_path) {
        drop(file);
        let _ = fs::remove_file(tmp_path);
        return Err(err);
    }
    Ok(file)
}

pub(super) fn finalize_created_key(key_path: &Path, remove_on_error: bool) -> anyhow::Result<()> {
    if let Err(err) = apply_restricted_acl(key_path) {
        if remove_on_error {
            let _ = fs::remove_file(key_path);
        }
        return Err(err);
    }
    Ok(())
}

fn apply_restricted_acl(path: &Path) -> anyhow::Result<()> {
    let owner_sid = current_process_user_sid()?;
    let mut cmd = Command::new("icacls");
    cmd.arg(path)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg("*S-1-5-18:(F)")
        .arg("*S-1-5-32-544:(F)");
    if owner_sid != "S-1-5-18" && owner_sid != "S-1-5-32-544" {
        cmd.arg(format!("*{owner_sid}:(F)"));
    }
    let out = cmd
        .output()
        .with_context(|| format!("failed to invoke icacls for {}", path.display()))?;
    ensure!(
        out.status.success(),
        "icacls failed to restrict NTFS ACLs on {}: {}",
        path.display(),
        String::from_utf8_lossy(&out.stderr).trim()
    );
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
    let sddl = read_handle_dacl_sddl(file, key_path)?;
    validate_key_sddl(&sddl, key_path)?;
    Ok(())
}

pub(super) fn is_lock_violation_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|io_err| io_err.raw_os_error() == Some(ERROR_LOCK_VIOLATION))
    })
}

/// Queries the current process token user SID (e.g. `S-1-5-18` or `S-1-5-21-...`)
/// directly from Win32 instead of trusting the spoofable `USERNAME` environment variable.
pub(crate) fn current_process_user_sid() -> anyhow::Result<String> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns the pseudo-handle for this process;
    // `OpenProcessToken` writes a valid handle to `token` on non-zero return.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    ensure!(
        opened != 0,
        "OpenProcessToken failed: {}",
        io::Error::last_os_error()
    );
    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` is an owned Win32 handle opened by `OpenProcessToken`.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    let _guard = HandleGuard(token);

    let mut needed: u32 = 0;
    // SAFETY: Passing null buffer with length 0 queries the required byte size.
    unsafe {
        GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
    }
    ensure!(
        needed as usize >= std::mem::size_of::<TOKEN_USER>(),
        "GetTokenInformation(TokenUser) returned invalid length {needed}"
    );
    let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: `buf` is 8-byte aligned and at least `needed` bytes long.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    ensure!(
        ok != 0,
        "GetTokenInformation(TokenUser) failed: {}",
        io::Error::last_os_error()
    );
    // SAFETY: Buffer starts with a valid `TOKEN_USER` populated by `GetTokenInformation`.
    let sid = unsafe { (*(buf.as_ptr().cast::<TOKEN_USER>())).User.Sid };
    let mut sid_wstr: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` is valid for the lifetime of `buf`; `ConvertSidToStringSidW` allocates `sid_wstr`.
    let conv = unsafe { ConvertSidToStringSidW(sid, &mut sid_wstr) };
    ensure!(
        conv != 0 && !sid_wstr.is_null(),
        "ConvertSidToStringSidW failed: {}",
        io::Error::last_os_error()
    );
    let sid_str = unsafe { read_and_free_local_wstr(sid_wstr) };
    ensure!(
        sid_str.starts_with("S-1-")
            && sid_str
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'S' | b'-')),
        "unexpected SID format {sid_str:?}"
    );
    Ok(sid_str)
}

fn read_handle_dacl_sddl(file: &File, key_path: &Path) -> anyhow::Result<String> {
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `file.as_raw_handle()` is a live OS file handle; `GetSecurityInfo` allocates `sd`.
    let rc = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    };
    ensure!(
        rc == 0 && !sd.is_null(),
        "GetSecurityInfo failed for {} (win32 error {rc})",
        key_path.display()
    );
    struct LocalFreeGuard(HLOCAL);
    impl Drop for LocalFreeGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` was allocated by Win32 security APIs via LocalAlloc.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
    let _sd_guard = LocalFreeGuard(sd);

    let mut sddl_wstr: *mut u16 = ptr::null_mut();
    // SAFETY: `sd` is valid until `_sd_guard` drops.
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut sddl_wstr,
            ptr::null_mut(),
        )
    };
    ensure!(
        ok != 0 && !sddl_wstr.is_null(),
        "ConvertSecurityDescriptorToStringSecurityDescriptorW failed for {}: {}",
        key_path.display(),
        io::Error::last_os_error()
    );
    Ok(unsafe { read_and_free_local_wstr(sddl_wstr) })
}

/// SAFETY: `ptr` must be a non-null NUL-terminated UTF-16 buffer allocated by Win32 LocalAlloc.
unsafe fn read_and_free_local_wstr(ptr: *mut u16) -> String {
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        let text = String::from_utf16_lossy(slice);
        LocalFree(ptr.cast());
        text
    }
}

fn validate_key_sddl(sddl: &str, key_path: &Path) -> anyhow::Result<()> {
    let Some(dacl_start) = sddl.find("D:") else {
        bail!(
            "device key {} has no NTFS DACL ({sddl:?}); restrict ACLs to SYSTEM/Administrators/owner",
            key_path.display()
        );
    };
    let dacl = &sddl[dacl_start + 2..];
    if dacl.contains("NO_ACCESS_CONTROL") || !dacl.contains('(') {
        bail!(
            "device key {} has an unrestricted or empty NTFS DACL ({sddl:?})",
            key_path.display()
        );
    }
    let mut rest = dacl;
    while let Some(open) = rest.find('(') {
        let after = &rest[open + 1..];
        let Some(close) = after.find(')') else {
            return Err(anyhow!("malformed SDDL DACL on {}", key_path.display()));
        };
        let ace = &after[..close];
        let fields: Vec<&str> = ace.split(';').collect();
        if fields.len() >= 6 && (fields[0] == "A" || fields[0] == "OA") {
            let trustee = fields[5].trim();
            if FORBIDDEN_TRUSTEES
                .iter()
                .any(|bad| trustee.eq_ignore_ascii_case(bad))
            {
                bail!(
                    "device key {} is readable by broad Windows group {trustee:?}; run: icacls \"{}\" /inheritance:r /grant:r *S-1-5-18:(F) *S-1-5-32-544:(F)",
                    key_path.display(),
                    key_path.display()
                );
            }
        }
        rest = &after[close + 1..];
    }
    Ok(())
}
