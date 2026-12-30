use super::*;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

#[test]
fn creates_0600_key_and_reloads_same_endpoint_id() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("nested").join("device.key");

    let id1 = init_key(&key_path).unwrap();
    #[cfg(unix)]
    {
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let pub_text = fs::read_to_string(public_id_path(&key_path)).unwrap();
    assert_eq!(pub_text.trim(), id1.to_string());

    let id2 = init_key(&key_path).unwrap();
    assert_eq!(id1, id2);

    let loaded = load_and_lock(&key_path).unwrap();
    assert_eq!(loaded.endpoint_id(), id1);
}

#[cfg(unix)]
#[test]
fn refuses_group_or_other_readable_key_file() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("device.key");
    init_key(&key_path).unwrap();

    let is_root = unsafe { libc::geteuid() } == 0;
    let mut bad_modes = vec![0o644, 0o604, 0o660, 0o650, 0o601];
    if !is_root {
        bad_modes.push(0o640);
    }
    for bad_mode in bad_modes {
        fs::set_permissions(&key_path, fs::Permissions::from_mode(bad_mode)).unwrap();
        let err = load_and_lock(&key_path).unwrap_err().to_string();
        assert!(
            err.contains("insecure permissions"),
            "expected permission error for mode {bad_mode:04o}, got: {err}"
        );
        assert!(read_endpoint_id(&key_path).is_err());
    }
}

#[cfg(unix)]
#[test]
fn allows_root_owned_group_readonly_key_and_rejects_unsafe_owners_or_modes() {
    let p = Path::new("/etc/irohnet/home/device.key");

    // Hardened service setup: root:irohnet 0640 or 0440 read by unprivileged daemon (uid 993) or root (uid 0).
    for mode in [0o600, 0o400, 0o640, 0o440] {
        assert!(
            platform::check_key_owner_and_mode(0, 993, mode, p).is_ok(),
            "root-owned {mode:04o} should be allowed for service uid"
        );
        assert!(
            platform::check_key_owner_and_mode(0, 0, mode, p).is_ok(),
            "root-owned {mode:04o} should be allowed for root"
        );
    }

    // Root-owned key must still forbid group-write, group-exec, and world access.
    for bad_mode in [0o660, 0o650, 0o644, 0o641, 0o604, 0o666] {
        assert!(
            platform::check_key_owner_and_mode(0, 993, bad_mode, p).is_err(),
            "root-owned {bad_mode:04o} must be rejected"
        );
    }

    // Self-owned non-root key allows 0600/0400 and rejects any group/world bits.
    assert!(platform::check_key_owner_and_mode(993, 993, 0o600, p).is_ok());
    assert!(platform::check_key_owner_and_mode(993, 993, 0o400, p).is_ok());
    assert!(platform::check_key_owner_and_mode(993, 993, 0o640, p).is_err());
    assert!(platform::check_key_owner_and_mode(993, 993, 0o644, p).is_err());

    // Key owned by an unrelated non-root uid is always rejected.
    assert!(platform::check_key_owner_and_mode(1000, 993, 0o600, p).is_err());
    assert!(platform::check_key_owner_and_mode(1000, 993, 0o640, p).is_err());
}

#[test]
fn refuses_malformed_or_truncated_key_file() {
    let dir = tempfile::tempdir().unwrap();
    for (name, content) in [
        ("empty.key", ""),
        ("short.key", "deadbeef\n"),
        ("nonhex.key", &"z".repeat(64)),
    ] {
        let key_path = dir.path().join(name);
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(&key_path).unwrap();
        f.write_all(content.as_bytes()).unwrap();
        drop(f);
        assert!(
            load_and_lock(&key_path).is_err(),
            "expected error for {name}"
        );
    }
}

#[test]
fn exclusive_lock_blocks_second_daemon_until_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("device.key");
    let id = init_key(&key_path).unwrap();

    let first = load_and_lock(&key_path).unwrap();
    assert_eq!(first.endpoint_id(), id);

    let err = load_and_lock(&key_path).unwrap_err().to_string();
    assert!(err.contains("already locked"), "{err}");

    // read_endpoint_id does not take the daemon lock, so it succeeds while
    // the daemon is running.
    assert_eq!(read_endpoint_id(&key_path).unwrap(), id);

    drop(first);
    let second = load_and_lock(&key_path).unwrap();
    assert_eq!(second.endpoint_id(), id);
}

#[test]
fn debug_output_never_contains_secret_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("device.key");
    let device_key = load_or_create_and_lock(&key_path).unwrap();

    let secret_hex = encode_secret_hex(device_key.secret_key());
    let debug_str = format!("{device_key:?}");
    assert!(debug_str.contains(&device_key.endpoint_id().to_string()));
    assert!(!debug_str.contains(secret_hex.as_str()));
}

#[test]
fn load_and_lock_does_not_write_to_key_directory() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("device.key");
    let id = init_key(&key_path).unwrap();
    let pub_path = public_id_path(&key_path);
    fs::remove_file(&pub_path).unwrap();

    // Daemon startup via load_and_lock must not recreate .pub in /etc.
    let loaded = load_and_lock(&key_path).unwrap();
    assert_eq!(loaded.endpoint_id(), id);
    assert!(
        !pub_path.exists(),
        "load_and_lock should not write sibling .pub file"
    );
}

#[test]
fn encrypted_key_create_migrate_unlock_and_read_pubkey_without_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    let pass = "strong-test-passphrase-1234";

    // 1. Fresh encrypted key creation.
    let enc_path = dir.path().join("admin-enc.key");
    let enc_id = create_encrypted_key_file(&enc_path, pass).unwrap();
    assert!(is_encrypted_key_file(&enc_path).unwrap());
    assert_eq!(read_endpoint_id(&enc_path).unwrap(), enc_id);
    assert!(load_and_lock(&enc_path).is_err());
    assert!(load_and_lock_with_passphrase(&enc_path, Some("wrong-passphrase-999")).is_err());
    let unlocked = load_and_lock_with_passphrase(&enc_path, Some(pass)).unwrap();
    assert_eq!(unlocked.endpoint_id(), enc_id);
    drop(unlocked);

    // 2. Migrate an existing unencrypted raw key in place, preserving its identity.
    let raw_path = dir.path().join("admin-raw.key");
    let raw_id = init_key(&raw_path).unwrap();
    assert!(!is_encrypted_key_file(&raw_path).unwrap());
    let migrated_id = encrypt_existing_key_file(&raw_path, pass).unwrap();
    assert_eq!(migrated_id, raw_id);
    assert!(is_encrypted_key_file(&raw_path).unwrap());
    assert_eq!(read_endpoint_id(&raw_path).unwrap(), raw_id);
    assert!(
        encrypt_existing_key_file(&raw_path, pass).is_err(),
        "must refuse double-encrypting an already-encrypted key"
    );
    let unlocked = load_and_lock_with_passphrase(&raw_path, Some(pass)).unwrap();
    assert_eq!(unlocked.endpoint_id(), raw_id);
}
