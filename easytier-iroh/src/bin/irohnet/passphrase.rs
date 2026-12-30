//! Passphrase loading and hidden-echo TTY prompting for encrypted `admin.key` files.

use std::{
    io::{self, BufRead as _, Write as _},
    path::Path,
};

use anyhow::{Context as _, bail, ensure};
use easytier_iroh::{
    bundle_store::read_bounded_file,
    key_encrypt::MIN_KEY_PASSPHRASE_BYTES,
    key_store::{DeviceKey, is_encrypted_key_file, load_and_lock, load_and_lock_with_passphrase},
};
use zeroize::{Zeroize as _, Zeroizing};

pub(crate) const ADMIN_KEY_PASSPHRASE_ENV: &str = "IROHNET_ADMIN_KEY_PASSPHRASE";
const MAX_PASSPHRASE_FILE_BYTES: usize = 4096;

fn trim_trailing_newlines(buf: &mut Zeroizing<String>) {
    let trimmed_len = buf.trim_end_matches(['\r', '\n']).len();
    buf.truncate(trimmed_len);
}

/// Loads an admin signing key, prompting for a passphrase only when the key
/// file is encrypted (unencrypted legacy raw keys load with zero prompts).
pub(crate) fn load_admin_key_interactive(
    admin_key_path: &Path,
    passphrase_file: Option<&Path>,
) -> anyhow::Result<DeviceKey> {
    if !is_encrypted_key_file(admin_key_path)? {
        return load_and_lock(admin_key_path);
    }
    let pass = resolve_unlock_passphrase(admin_key_path, passphrase_file)?;
    load_and_lock_with_passphrase(admin_key_path, Some(&pass))
}

/// Resolves a new encryption passphrase (enforcing minimum length and
/// confirming on interactive TTY prompts).
pub(crate) fn read_new_key_passphrase(
    passphrase_file: Option<&Path>,
) -> anyhow::Result<Zeroizing<String>> {
    let pass = if let Some(path) = passphrase_file {
        read_passphrase_file(path)?
    } else if let Ok(env_val) = std::env::var(ADMIN_KEY_PASSPHRASE_ENV) {
        let mut pass = Zeroizing::new(env_val);
        trim_trailing_newlines(&mut pass);
        pass
    } else {
        let first = read_passphrase_tty("Enter passphrase for admin key: ")?;
        let confirm = read_passphrase_tty("Confirm passphrase: ")?;
        ensure!(
            first.as_str() == confirm.as_str(),
            "passphrases do not match"
        );
        first
    };
    ensure!(
        pass.len() >= MIN_KEY_PASSPHRASE_BYTES,
        "admin key passphrase must be at least {MIN_KEY_PASSPHRASE_BYTES} bytes long"
    );
    Ok(pass)
}

fn resolve_unlock_passphrase(
    admin_key_path: &Path,
    passphrase_file: Option<&Path>,
) -> anyhow::Result<Zeroizing<String>> {
    if let Some(path) = passphrase_file {
        return read_passphrase_file(path);
    }
    if let Ok(env_val) = std::env::var(ADMIN_KEY_PASSPHRASE_ENV) {
        let mut pass = Zeroizing::new(env_val);
        trim_trailing_newlines(&mut pass);
        ensure!(
            !pass.is_empty(),
            "{ADMIN_KEY_PASSPHRASE_ENV} is set but empty"
        );
        return Ok(pass);
    }
    if !stdin_is_tty() {
        bail!(
            "admin key {} is encrypted; pass --passphrase-file, set {ADMIN_KEY_PASSPHRASE_ENV}, or run interactively",
            admin_key_path.display()
        );
    }
    let prompt = format!("Enter passphrase for {}: ", admin_key_path.display());
    read_passphrase_tty(&prompt)
}

fn read_passphrase_file(path: &Path) -> anyhow::Result<Zeroizing<String>> {
    let bytes = read_bounded_file(path, MAX_PASSPHRASE_FILE_BYTES)
        .with_context(|| format!("failed to read passphrase file {}", path.display()))?;
    let mut text = match String::from_utf8(bytes) {
        Ok(s) => Zeroizing::new(s),
        Err(err) => {
            let mut raw = err.into_bytes();
            raw.zeroize();
            bail!("passphrase file {} is not valid UTF-8", path.display());
        }
    };
    trim_trailing_newlines(&mut text);
    ensure!(
        !text.is_empty(),
        "passphrase file {} is empty",
        path.display()
    );
    Ok(text)
}

#[cfg(unix)]
fn stdin_is_tty() -> bool {
    // SAFETY: `isatty` is a standard POSIX query with no memory safety preconditions.
    unsafe { libc::isatty(libc::STDIN_FILENO) != 0 }
}

#[cfg(unix)]
fn read_passphrase_tty(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    ensure!(
        stdin_is_tty(),
        "cannot prompt for passphrase without an interactive terminal; pass --passphrase-file or set {ADMIN_KEY_PASSPHRASE_ENV}"
    );
    let mut err_out = io::stderr();
    write!(err_out, "{prompt}")?;
    err_out.flush()?;

    let mut orig = std::mem::MaybeUninit::<libc::termios>::uninit();
    // SAFETY: `tcgetattr` initializes `orig` on return code 0.
    let rc = unsafe { libc::tcgetattr(libc::STDIN_FILENO, orig.as_mut_ptr()) };
    ensure!(
        rc == 0,
        "failed to read terminal attributes: {}",
        io::Error::last_os_error()
    );
    // SAFETY: `rc == 0`, so `orig` is initialized.
    let orig = unsafe { orig.assume_init() };

    struct EchoGuard(libc::termios);
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            // SAFETY: Restores the terminal attributes captured above.
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.0);
            }
        }
    }
    let mut no_echo = orig;
    no_echo.c_lflag &= !libc::ECHO;
    // SAFETY: `no_echo` is a valid modified copy of `orig`.
    let set_rc = unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &no_echo) };
    ensure!(
        set_rc == 0,
        "failed to disable terminal echo: {}",
        io::Error::last_os_error()
    );
    let _guard = EchoGuard(orig);

    let mut line = Zeroizing::new(String::new());
    io::stdin()
        .lock()
        .read_line(&mut line)
        .context("failed to read passphrase from terminal")?;
    let _ = writeln!(err_out);
    trim_trailing_newlines(&mut line);
    Ok(line)
}

#[cfg(windows)]
fn stdin_is_tty() -> bool {
    use windows_sys::Win32::System::Console::{GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE};
    let mut mode: u32 = 0;
    // SAFETY: Standard Win32 console handle query.
    unsafe {
        let handle = GetStdHandle(STD_INPUT_HANDLE);
        GetConsoleMode(handle, &mut mode) != 0
    }
}

#[cfg(windows)]
fn read_passphrase_tty(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::Console::{
        ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
    };

    ensure!(
        stdin_is_tty(),
        "cannot prompt for passphrase without an interactive console; pass --passphrase-file or set {ADMIN_KEY_PASSPHRASE_ENV}"
    );
    let mut err_out = io::stderr();
    write!(err_out, "{prompt}")?;
    err_out.flush()?;

    // SAFETY: `GetStdHandle` returns the process's stdin handle; `GetConsoleMode` succeeded above.
    let handle: HANDLE = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    let mut orig_mode: u32 = 0;
    ensure!(
        unsafe { GetConsoleMode(handle, &mut orig_mode) } != 0,
        "GetConsoleMode failed: {}",
        io::Error::last_os_error()
    );

    struct ConsoleEchoGuard {
        handle: HANDLE,
        orig_mode: u32,
    }
    impl Drop for ConsoleEchoGuard {
        fn drop(&mut self) {
            // SAFETY: Restores the original console mode captured above.
            unsafe {
                SetConsoleMode(self.handle, self.orig_mode);
            }
        }
    }
    ensure!(
        unsafe { SetConsoleMode(handle, orig_mode & !ENABLE_ECHO_INPUT) } != 0,
        "SetConsoleMode failed: {}",
        io::Error::last_os_error()
    );
    let _guard = ConsoleEchoGuard { handle, orig_mode };

    let mut line = Zeroizing::new(String::new());
    io::stdin()
        .lock()
        .read_line(&mut line)
        .context("failed to read passphrase from console")?;
    let _ = writeln!(err_out);
    trim_trailing_newlines(&mut line);
    Ok(line)
}
