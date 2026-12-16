use super::*;

#[test]
fn creates_0600_key_and_reloads_same_endpoint_id() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("nested").join("device.key");

    let id1 = init_key(&key_path).unwrap();
    let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let pub_text = fs::read_to_string(public_id_path(&key_path)).unwrap();
    assert_eq!(pub_text.trim(), id1.to_string());

    let id2 = init_key(&key_path).unwrap();
    assert_eq!(id1, id2);

    let loaded = load_and_lock(&key_path).unwrap();
    assert_eq!(loaded.endpoint_id(), id1);
}

#[test]
fn refuses_group_or_other_readable_key_file() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("device.key");
    init_key(&key_path).unwrap();

    for bad_mode in [0o644, 0o640, 0o604, 0o660, 0o601] {
        fs::set_permissions(&key_path, fs::Permissions::from_mode(bad_mode)).unwrap();
        let err = load_and_lock(&key_path).unwrap_err().to_string();
        assert!(
            err.contains("insecure permissions"),
            "expected permission error for mode {bad_mode:04o}, got: {err}"
        );
        assert!(read_endpoint_id(&key_path).is_err());
    }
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
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key_path)
            .unwrap();
        f.write_all(content.as_bytes()).unwrap();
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
